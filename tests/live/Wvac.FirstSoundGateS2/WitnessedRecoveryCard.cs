using System.Security.Cryptography;

namespace Wvac.FirstSoundGateS2;

internal sealed partial class RecoveryCard
{
    internal const string WitnessedCardCode = "WVAC_WITNESSED_RECOVERY_CARD_V1";
    internal bool IsWitnessed => Payload.Code == WitnessedCardCode && Payload.Version == 1;

    internal static RecoveryCard CreateWitnessed(WitnessedRecoveryPayload payload)
    {
        var outer = new RecoveryCardPayload
        {
            Code = WitnessedCardCode, Version = 1, RunId = RequireRunId(payload.RunId),
            SourceCommit = payload.ToolingCommit, SourceTree = payload.ToolingTree,
            ArtifactManifestSha256 = payload.ManifestSha256, ApprovalDigest = payload.Scope.ScopeSha256,
            Revision = 0, ForwardClosed = false, ProtectedBaseline = "",
            ProtectedWitnessedProgress = "", Steps = Operations.Select(operation => new RecoveryStep
            {
                Name = operation.Name, InverseIntent = operation.InverseIntent,
                State = NotStarted, ObligationCreated = false,
            }).ToList(), RestorationSamples = [],
        };
        byte[] clear = WitnessedRecoveryCodec.Encode(payload);
        try
        {
            var canonical = WitnessedRecoveryCodec.Decode<WitnessedRecoveryPayload>(clear);
            canonical.Validate(outer);
            outer.ProtectedBaseline = ProtectWitnessedValue(canonical);
            outer.ProtectedWitnessedProgress = ProtectWitnessedValue(new WitnessedProgress(
                WitnessedProgress.ProgressCode, payload.RunId, [], null, null, null, null, [], [], null, null, []));
            return new(outer);
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }
    private static string ProtectWitnessedValue<T>(T value)
    {
        byte[] clear = WitnessedRecoveryCodec.Encode(value), encrypted = [];
        try { encrypted = CurrentUserDpapi.Protect(clear); return Convert.ToBase64String(encrypted); }
        finally { CryptographicOperations.ZeroMemory(clear); CryptographicOperations.ZeroMemory(encrypted); }
    }
    private static T ReadWitnessedValue<T>(string protectedValue)
    {
        byte[] encrypted = DecodePrivate(protectedValue), clear = [];
        try { clear = CurrentUserDpapi.Unprotect(encrypted); return WitnessedRecoveryCodec.Decode<T>(clear); }
        finally { CryptographicOperations.ZeroMemory(clear); CryptographicOperations.ZeroMemory(encrypted); }
    }
    private WitnessedRecoveryPayload ReadWitnessedPayload()
    {
        if (!IsWitnessed) throw new GateS2Exception("witnessed_card_required");
        var payload = ReadWitnessedValue<WitnessedRecoveryPayload>(Payload.ProtectedBaseline);
        payload.Validate(Payload);
        return payload;
    }
    internal T ConsumeWitnessedRecoveryState<T>(Func<WitnessedRecoveryState, T> consumer)
    {
        var payload = ReadWitnessedPayload();
        var progress = ReadWitnessedValue<WitnessedProgress>(Payload.ProtectedWitnessedProgress
            ?? throw new GateS2Exception("witnessed_progress_missing"));
        Dictionary<string, WitnessedStepEvidence> evidence = new(StringComparer.Ordinal);
        foreach (var step in Payload.Steps.Where(step => step.ProtectedEvidence is not null))
        {
            var value = ReadWitnessedValue<WitnessedStepEvidence>(step.ProtectedEvidence!);
            value.Validate(payload, step.Name, step.ObligationCreated, step.State == OutcomeUnknown);
            if (value.Stop is not null || step.State == Failed && value.FirstSound?.Verdict != "FAIL" ||
                step.State == Completed && value.FirstSound?.Verdict == "FAIL")
                throw new GateS2Exception("witnessed_state_evidence_invalid");
            evidence.Add(step.Name, value);
        }
        var state = new WitnessedRecoveryState(payload, evidence, progress);
        ValidateWitnessedProgress(state);
        ValidateWitnessedCrossEvidence(state);
        return consumer(state);
    }
    private void ValidateWitnessedProgress(WitnessedRecoveryState state)
    {
        var p = state.Progress;
        if (p.Code != WitnessedProgress.ProgressCode || p.RunId != state.Payload.RunId ||
            p.Baselines is null || p.Attempts is null || p.FinalSamples is null || p.SecurityStarts is null ||
            p.Attempts.Length > 16 || p.FinalSamples.Length > 2)
            throw new GateS2Exception("witnessed_progress_invalid");
        if (p.SecurityStarts.Length > 4 || p.SecurityStarts.Select(x => x.Operation).Distinct(StringComparer.Ordinal).Count() !=
            p.SecurityStarts.Length || p.SecurityStarts.Any(x => x.Operation is not ("security_prepare" or
                "reboot_after_security_prepare" or "security_restore" or "reboot_after_security_restore") ||
                x.StartedAtUtc == default || x.StartedAtUtc.Offset != TimeSpan.Zero))
            throw new GateS2Exception("witnessed_security_start_invalid");
        if (p.Baselines.Length != 0)
        {
            RequireRunId(p.BaselineSampleId!);
            if (p.BaselineCapturedAtUtc is null || p.AudioAdjustStartedAtUtc is null ||
                p.BaselineCapturedAtUtc < p.AudioAdjustStartedAtUtc)
                throw new GateS2Exception("witnessed_target_baseline_invalid");
            WitnessedTargetControl.RequireFour(p.Baselines, state.Payload.Preparation.First.Audio);
            if (!state.Evidence.TryGetValue("driver_install", out var driver) || driver.Driver is null ||
                p.Baselines.Any(x => !driver.Driver.Targets.Any(y => x.SameBinding(y))))
                throw new GateS2Exception("witnessed_target_binding_invalid");
        }
        var keys = new HashSet<string>(StringComparer.Ordinal);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var sampleIds = new HashSet<string>(StringComparer.Ordinal);
        if (p.BaselineSampleId is not null) sampleIds.Add(p.BaselineSampleId);
        foreach (var attempt in p.Attempts)
        {
            if (attempt is null || attempt.Direction is not ("adjust" or "restore") ||
                attempt.Component is not ("volume" or "mute") ||
                attempt.State is not ("started" or "completed") ||
                !keys.Add(attempt.Direction + ":" + attempt.Role + ":" + attempt.Component) ||
                !ids.Add(attempt.AttemptId))
                throw new GateS2Exception("witnessed_attempt_invalid");
            RequireRunId(attempt.AttemptId);
            var operationStart = attempt.Direction == "adjust" ? p.AudioAdjustStartedAtUtc : p.AudioRestoreStartedAtUtc;
            if (operationStart is null || attempt.StartedAtUtc < operationStart || attempt.StartedAtUtc.Offset != TimeSpan.Zero ||
                attempt.Readback is not null && !sampleIds.Add(attempt.Readback.SampleId))
                throw new GateS2Exception("witnessed_attempt_invalid");
            var baseline = p.Baselines.SingleOrDefault(x => x.Role == attempt.Role)
                ?? throw new GateS2Exception("witnessed_attempt_invalid");
            var desired = attempt.Direction == "adjust" ? baseline with { Volume = 0.25, Muted = false } : baseline;
            if (attempt.Desired != desired || (attempt.State == "completed") != (attempt.Readback is not null))
                throw new GateS2Exception("witnessed_attempt_invalid");
            if (attempt.Readback is not null)
                RequireTargetReadback(state, attempt, attempt.Readback, requireFresh: false);
        }
        if (p.Restoration is not null)
        {
            RequireRestorationChronology(state, p.Restoration);
            RequireTargetsMatch(p.Baselines, p.Restoration.Controls, values: true);
            RequireRunId(p.Restoration.SampleId);
            if (!state.Evidence.TryGetValue("wvac_audio_restore", out var restore) ||
                restore.Targets is null || WitnessedRecoveryCodec.Digest(restore.Targets) !=
                WitnessedRecoveryCodec.Digest(p.Restoration))
                throw new GateS2Exception("witnessed_restoration_invalid");
        }
        foreach (var sample in p.FinalSamples) sample.Validate(state.Payload);
        foreach (var sample in p.FinalSamples) RequireFinalChronology(state, sample);
        if (p.FinalSamples.Length != Payload.RestorationSamples.Count ||
            p.FinalSamples.Where((x, i) => x.StableDigest() != Payload.RestorationSamples[i]).Any())
            throw new GateS2Exception("witnessed_restoration_invalid");
        if (p.FinalSamples.Length > 0 && (p.FinalStartedAtUtc is null ||
            p.FinalSamples.Where((x, i) => x.CaptureIndex != i + 1 ||
                x.CapturedAtUtc < p.FinalStartedAtUtc.Value).Any()))
            throw new GateS2Exception("witnessed_restoration_invalid");
        if (p.FinalSamples.Length == 2 && (p.FinalSamples[0].SampleId == p.FinalSamples[1].SampleId ||
            p.FinalSamples[1].CapturedAtUtc <= p.FinalSamples[0].CapturedAtUtc ||
            p.FinalSamples[0].StableDigest() != p.FinalSamples[1].StableDigest()))
            throw new GateS2Exception("witnessed_restoration_invalid");
    }
    private void ValidateWitnessedCrossEvidence(WitnessedRecoveryState state)
    {
        foreach (var (name, value) in state.Evidence)
        {
            if (value.Security is { } security)
            {
                var start = state.Progress.SecurityStarts.SingleOrDefault(x => x.Operation == name)
                    ?? throw new GateS2Exception("witnessed_security_start_missing");
                if (security.CapturedAtUtc < start.StartedAtUtc ||
                    state.Evidence.Any(x => x.Key != name && x.Value.Security?.SampleId == security.SampleId))
                    throw new GateS2Exception("witnessed_security_sample_replayed");
                string? previous = name switch { "reboot_after_security_prepare" => "security_prepare",
                    "reboot_after_security_restore" => "security_restore", _ => null };
                if (previous is not null)
                {
                    var before = state.Evidence.GetValueOrDefault(previous)?.Security
                        ?? throw new GateS2Exception("witnessed_security_previous_missing");
                    if (security.State.BootIdentity == before.State.BootIdentity ||
                        security.CapturedAtUtc <= before.CapturedAtUtc)
                        throw new GateS2Exception("witnessed_security_boot_transition_missing");
                }
            }
            if (value.NoMutationRequired)
            {
                string source = name switch { "wvac_audio_restore" => "wvac_audio_adjust",
                    "driver_uninstall" => "driver_install", "certificate_cleanup" => "certificate_create",
                    _ => throw new GateS2Exception("witnessed_no_mutation_invalid") };
                if (Step(source).State != NotStarted || state.Progress.Attempts.Length != 0 &&
                    name == "wvac_audio_restore")
                    throw new GateS2Exception("witnessed_no_mutation_invalid");
            }
            if (value.DriverAbsence is { } absence)
            {
                var acquired = state.Evidence.GetValueOrDefault("driver_install")?.Driver
                    ?? throw new GateS2Exception("witnessed_owned_selector_missing");
                if (absence.DeviceInstanceId != acquired.DeviceInstanceId || absence.PublishedInf != acquired.PublishedInf ||
                    absence.InstalledInfSha256 != acquired.InstalledInfSha256)
                    throw new GateS2Exception("witnessed_owned_selector_mismatch");
            }
            if (value.CertificateAbsence is { } cert)
            {
                var acquired = state.Evidence.GetValueOrDefault("certificate_create")?.Certificate
                    ?? throw new GateS2Exception("witnessed_owned_selector_missing");
                if (cert.Thumbprint != acquired.Thumbprint || cert.DerSha256 != acquired.DerSha256 ||
                    cert.PublicKeySha256 != acquired.PublicKeySha256 || cert.KeyName != acquired.KeyName)
                    throw new GateS2Exception("witnessed_owned_selector_mismatch");
            }
            if (value.Targets is { } targets)
            {
                if (state.Progress.Baselines.Length != 4)
                    throw new GateS2Exception("witnessed_target_baseline_missing");
                RequireTargetsMatch(state.Progress.Baselines, targets.Controls, values: name == "wvac_audio_restore");
                if (name == "wvac_audio_adjust" && Step(name).State == Completed &&
                    (state.Progress.Attempts.Count(a => a.Direction == "adjust" && a.State == "completed") != 8 ||
                     targets.Controls.Any(c => c.Volume != 0.25 || c.Muted)))
                    throw new GateS2Exception("witnessed_target_attempt_missing");
            }
            if (value.Final is { } final)
            {
                if (final.CaptureIndex != 0 || state.Progress.FinalStartedAtUtc is null ||
                    final.CapturedAtUtc < state.Progress.FinalStartedAtUtc)
                    throw new GateS2Exception("witnessed_restoration_invalid");
                RequireFinalChronology(state, final);
            }
        }
    }
    private string ProtectWitnessedEvidence(string operation, bool obligation, bool unknown, string request)
    {
        byte[] clear = DecodePrivate(request);
        try
        {
            var value = WitnessedRecoveryCodec.Decode<WitnessedStepEvidence>(clear);
            value.Validate(ReadWitnessedPayload(), operation, obligation, unknown);
            return ProtectWitnessedValue(value);
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }
    internal string? ReadFirstSoundVerdict() => IsWitnessed
        ? ConsumeWitnessedRecoveryState(state => state.Evidence.GetValueOrDefault("first_sound_test")?.FirstSound?.Verdict)
        : ConsumePrivateRecoveryState(state => state.Evidence.GetValueOrDefault("first_sound_test")?.FirstSound?.Verdict);
    private PrivateFirstSoundStopV1 ReadWitnessedFirstSoundStop()
    {
        var payload = ReadWitnessedPayload();
        var evidence = ReadWitnessedValue<WitnessedStepEvidence>(Payload.ProtectedFirstSoundStop!);
        evidence.Validate(payload, "first_sound_test", false, false);
        var stop = evidence.Stop ?? throw new GateS2Exception("first_sound_stop_evidence_required");
        if (stop.ProcessPinSetSha256 != payload.ProcessBindingSha256)
            throw new GateS2Exception("first_sound_stop_binding_mismatch");
        bool exact = ConsumeWitnessedRecoveryState(state => state.Evidence.TryGetValue("driver_install", out var value) &&
            value.Driver is { } driver && driver.DeviceInstanceId == stop.DeviceInstanceId &&
            driver.PublishedInf == stop.PublishedInf);
        if (!exact) throw new GateS2Exception("first_sound_stop_selector_mismatch");
        return stop;
    }
    private void WriteWitnessedProgress(WitnessedProgress progress) =>
        Payload.ProtectedWitnessedProgress = ProtectWitnessedValue(progress);

    internal void RecordWitnessedTargets(WitnessedTargetObservation observation)
    {
        _ = RequireStarted("wvac_audio_adjust");
        var state = ConsumeWitnessedRecoveryState(x => x);
        if (state.Progress.Baselines.Length != 0 || state.Progress.Attempts.Length != 0)
            throw new GateS2Exception("witnessed_baseline_retry_forbidden");
        RequireRunId(observation.SampleId); WitnessedRecoveryCodec.RequireFresh(observation.CapturedAtUtc);
        var acquired = state.Evidence.GetValueOrDefault("driver_install")?.Driver
            ?? throw new GateS2Exception("witnessed_owned_selector_missing");
        WitnessedTargetControl.RequireFour(observation.Controls, state.Payload.Preparation.First.Audio);
        RequireTargetsMatch(acquired.Targets, observation.Controls, values: false);
        if (state.Progress.AudioAdjustStartedAtUtc is null || observation.CapturedAtUtc < state.Progress.AudioAdjustStartedAtUtc)
            throw new GateS2Exception("witnessed_target_sample_replayed");
        WriteWitnessedProgress(state.Progress with { Baselines = observation.Controls,
            BaselineSampleId = observation.SampleId, BaselineCapturedAtUtc = observation.CapturedAtUtc });
    }
    internal string BeginWitnessedTarget(string role, string component, string direction)
    {
        _ = RequireStarted(direction == "adjust" ? "wvac_audio_adjust" :
            direction == "restore" ? "wvac_audio_restore" : throw new GateS2Exception("witnessed_attempt_invalid"));
        var state = ConsumeWitnessedRecoveryState(x => x);
        if (component is not ("volume" or "mute") || state.Progress.Attempts.Any(a =>
            a.Direction == direction && a.Role == role && a.Component == component) ||
            direction == "adjust" && state.Progress.Attempts.Any(a => a.Direction == "adjust" && a.State != "completed"))
            throw new GateS2Exception("witnessed_target_retry_forbidden");
        var baseline = state.Progress.Baselines.SingleOrDefault(x => x.Role == role)
            ?? throw new GateS2Exception("witnessed_target_baseline_missing");
        string id = Guid.NewGuid().ToString("D");
        var attempt = new WitnessedControlAttempt(role, component, direction, id, DateTimeOffset.UtcNow, "started",
            direction == "adjust" ? baseline with { Volume = 0.25, Muted = false } : baseline, null);
        WriteWitnessedProgress(state.Progress with { Attempts = [.. state.Progress.Attempts, attempt] });
        return id;
    }
    internal void CompleteWitnessedTarget(string attemptId, WitnessedTargetObservation observation)
    {
        var state = ConsumeWitnessedRecoveryState(x => x);
        var attempt = state.Progress.Attempts.SingleOrDefault(x => x.AttemptId == attemptId && x.State == "started")
            ?? throw new GateS2Exception("witnessed_target_retry_forbidden");
        _ = RequireStarted(attempt.Direction == "adjust" ? "wvac_audio_adjust" : "wvac_audio_restore");
        RequireTargetReadback(state, attempt, observation, requireFresh: true);
        if (observation.SampleId == state.Progress.BaselineSampleId ||
            state.Progress.Attempts.Any(x => x.Readback?.SampleId == observation.SampleId))
            throw new GateS2Exception("witnessed_target_sample_replayed");
        WriteWitnessedProgress(state.Progress with { Attempts = state.Progress.Attempts.Select(x =>
            x.AttemptId == attemptId ? x with { State = "completed", Readback = observation } : x).ToArray() });
    }
    private static void RequireTargetReadback(WitnessedRecoveryState state, WitnessedControlAttempt attempt,
        WitnessedTargetObservation observation, bool requireFresh)
    {
        RequireRunId(observation.SampleId);
        WitnessedTargetControl.RequireFour(observation.Controls, state.Payload.Preparation.First.Audio);
        RequireTargetsMatch(state.Progress.Baselines, observation.Controls, values: false);
        var observed = observation.Controls.Single(x => x.Role == attempt.Role);
        if (observation.CapturedAtUtc < attempt.StartedAtUtc ||
            (attempt.Component == "volume" ? observed.Volume != attempt.Desired.Volume :
                observed.Muted != attempt.Desired.Muted))
            throw new GateS2Exception("witnessed_target_postcondition_missing");
        if (requireFresh) WitnessedRecoveryCodec.RequireFresh(observation.CapturedAtUtc);
    }
    private static void RequireTargetsMatch(WitnessedTargetControl[] expected,
        WitnessedTargetControl[] observed, bool values)
    {
        if (expected.Length != 4 || observed.Length != 4 || expected.Any(x =>
            !observed.Any(y => values ? x == y : x.SameBinding(y))))
            throw new GateS2Exception("witnessed_target_binding_invalid");
    }
    private void ApplyWitnessedCompletion(string operation)
    {
        var state = ConsumeWitnessedRecoveryState(x => x);
        if (operation == "wvac_audio_restore" && state.Evidence[operation].Targets is { } targets)
        {
            WitnessedRecoveryCodec.RequireFresh(targets.CapturedAtUtc);
            RequireRestorationChronology(state, targets);
            WriteWitnessedProgress(state.Progress with { Restoration = targets });
        }
        if (state.Evidence[operation].DriverAbsence is { } driver)
            WitnessedRecoveryCodec.RequireFresh(driver.CapturedAtUtc);
        if (state.Evidence[operation].CertificateAbsence is { } certificate)
            WitnessedRecoveryCodec.RequireFresh(certificate.CapturedAtUtc);
        if (state.Evidence[operation].Final is { } final) WitnessedRecoveryCodec.RequireFresh(final.CapturedAtUtc);
        if (state.Evidence[operation].Security is { } security) WitnessedRecoveryCodec.RequireFresh(security.CapturedAtUtc);
    }
    internal static void RequireCurrentTargetSample(WitnessedRecoveryState state,
        WitnessedTargetObservation sample, string operation)
    {
        var p = state.Progress;
        var start = operation == "wvac_audio_adjust" ? p.AudioAdjustStartedAtUtc : p.AudioRestoreStartedAtUtc;
        if (start is null || sample.CapturedAtUtc < start || sample.SampleId == p.BaselineSampleId ||
            p.Attempts.Any(a => a.Readback?.SampleId == sample.SampleId ||
                a.Readback is not null && sample.CapturedAtUtc <= a.Readback.CapturedAtUtc))
            throw new GateS2Exception("witnessed_target_sample_replayed");
    }
    private static void RequireRestorationChronology(WitnessedRecoveryState state,
        WitnessedTargetObservation sample)
    {
        var p = state.Progress;
        if (p.AudioRestoreStartedAtUtc is null || sample.CapturedAtUtc < p.AudioRestoreStartedAtUtc ||
            sample.SampleId == p.BaselineSampleId || p.Attempts.Any(a => sample.CapturedAtUtc < a.StartedAtUtc ||
                a.Readback is not null && (sample.CapturedAtUtc <= a.Readback.CapturedAtUtc ||
                    sample.SampleId == a.Readback.SampleId)))
            throw new GateS2Exception("witnessed_restoration_sample_replayed");
    }
    private static void RequireFinalChronology(WitnessedRecoveryState state, WitnessedFinalSample sample)
    {
        var reboot = state.Evidence.GetValueOrDefault("reboot_after_security_restore")?.Security
            ?? throw new GateS2Exception("witnessed_final_security_missing");
        if (sample.Security != reboot.State || sample.CapturedAtUtc <= reboot.CapturedAtUtc ||
            state.Evidence.Values.Any(x => x.DriverAbsence is { } driver && sample.CapturedAtUtc <= driver.CapturedAtUtc ||
                x.CertificateAbsence is { } cert && sample.CapturedAtUtc <= cert.CapturedAtUtc) ||
            state.Progress.Restoration is { } audio && sample.CapturedAtUtc <= audio.CapturedAtUtc)
            throw new GateS2Exception("witnessed_final_sample_replayed");
    }
    internal void AddWitnessedRestorationSample(string request)
    {
        var state = ConsumeWitnessedRecoveryState(x => x);
        if (Step("final_restoration").State != Started || Step("final_restoration").ProtectedEvidence is null ||
            UnresolvedObligations().Any(x => x != "final_restoration") || state.Progress.FinalSamples.Length >= 2)
            throw new GateS2Exception("restoration_not_complete");
        byte[] clear = DecodePrivate(request);
        try
        {
            var sample = WitnessedRecoveryCodec.Decode<WitnessedFinalSample>(clear);
            sample.Validate(state.Payload); WitnessedRecoveryCodec.RequireFresh(sample.CapturedAtUtc);
            RequireFinalChronology(state, sample);
            var previous = state.Progress.FinalSamples.LastOrDefault();
            var initial = state.Evidence["final_restoration"].Final!;
            if (sample.CaptureIndex != state.Progress.FinalSamples.Length + 1 ||
                sample.CapturedAtUtc <= (previous?.CapturedAtUtc ?? initial.CapturedAtUtc) ||
                sample.SampleId == initial.SampleId || state.Progress.FinalSamples.Any(x => x.SampleId == sample.SampleId) ||
                previous is not null && previous.StableDigest() != sample.StableDigest())
                throw new GateS2Exception("witnessed_restoration_samples_invalid");
            string digest = sample.StableDigest();
            if (Payload.RestorationSamples.Count > 0 && Payload.RestorationSamples[0] != digest)
                throw new GateS2Exception("restoration_samples_unstable");
            WriteWitnessedProgress(state.Progress with { FinalSamples = [.. state.Progress.FinalSamples, sample] });
            Payload.RestorationSamples.Add(digest);
            if (Payload.RestorationSamples.Count == 2) Step("final_restoration").State = Completed;
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }
}
