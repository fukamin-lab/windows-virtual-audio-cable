using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Wvac.FirstSoundGateS2;

internal sealed class GateS2Exception(string reason) : Exception(reason)
{
    internal string Reason { get; } = reason;
}

internal sealed record RecoveryOperationDefinition(
    string Name,
    string InverseIntent,
    string? ResolvedBy,
    bool MayCreateObligation);

internal sealed class RecoveryStep
{
    public required string Name { get; set; }
    public required string InverseIntent { get; set; }
    public required string State { get; set; }
    public bool ObligationCreated { get; set; }
    public string? ProtectedEvidence { get; set; }
}

internal sealed class RecoveryCardPayload
{
    public required string Code { get; set; }
    public required int Version { get; set; }
    public required string RunId { get; set; }
    public required string SourceCommit { get; set; }
    public required string SourceTree { get; set; }
    public required string ArtifactManifestSha256 { get; set; }
    public required string ApprovalDigest { get; set; }
    public long Revision { get; set; }
    public bool ForwardClosed { get; set; }
    public required string ProtectedBaseline { get; set; }
    public required List<RecoveryStep> Steps { get; set; }
    public required List<string> RestorationSamples { get; set; }
    // Optional historical V1 extension; retained independently from the audio verdict.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ProtectedFirstSoundStop { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ProtectedWitnessedProgress { get; set; }
}

internal sealed class RecoveryCardEnvelope
{
    public required RecoveryCardPayload Payload { get; set; }
    public required string PayloadSha256 { get; set; }
}

internal sealed partial class RecoveryCard
{
    internal const string CardCode = "WVAC_FIRST_SOUND_RECOVERY_CARD_V1";
    internal const string NotStarted = "not_started";
    internal const string Started = "started";
    internal const string Completed = "completed";
    internal const string OutcomeUnknown = "outcome_unknown";
    internal const string Failed = "failed"; // Only a drained, validated First Sound FAIL.
    internal const int ForwardOperationCount = 6;

    internal static readonly IReadOnlyList<RecoveryOperationDefinition> Operations =
    [
        new("security_prepare", "restore_security_baseline", "security_restore", true),
        new("reboot_after_security_prepare", "reconcile_boot_security_state", null, false),
        new("certificate_create", "remove_run_owned_certificate_and_private_key", "certificate_cleanup", true),
        new("driver_install", "remove_exact_wvac_device_package_and_service", "driver_uninstall", true),
        new("wvac_audio_adjust", "restore_exact_wvac_endpoint_volume_and_mute", "wvac_audio_restore", true),
        new("first_sound_test", "stop_bounded_audio_and_preserve_evidence", null, false),
        new("wvac_audio_restore", "reconcile_target_audio_restoration", null, false),
        new("driver_uninstall", "reconcile_exact_driver_absence", null, false),
        new("certificate_cleanup", "reconcile_run_certificate_absence", null, false),
        new("security_restore", "reconcile_security_baseline", null, false),
        new("reboot_after_security_restore", "reconcile_restored_boot_security_state", null, false),
        new("final_restoration", "preserve_card_until_two_stable_samples", null, false),
    ];

    internal RecoveryCardPayload Payload { get; }

    internal RecoveryCard(RecoveryCardPayload payload)
    {
        Payload = payload;
        Validate();
    }

    internal static RecoveryCard Create(CardInitRequest request)
    {
        string runId = RequireRunId(request.RunId);
        RequireGitObjectId(request.SourceCommit);
        RequireGitObjectId(request.SourceTree);
        RequireSha(request.ArtifactManifestSha256);
        RequireSha(request.ApprovalDigest);
        byte[] privateBytes = DecodePrivate(request.PrivateRecoveryPayloadBase64);
        try
        {
            PrivateRecoveryPayloadV1 privatePayload =
                PrivateRecoveryCodec.DecodePayload(privateBytes, runId, request.SourceCommit,
                    request.SourceTree, request.ArtifactManifestSha256, request.ApprovalDigest);
            byte[] canonical = PrivateRecoveryCodec.EncodeCanonical(privatePayload);
            try
            {
                byte[] encrypted = CurrentUserDpapi.Protect(canonical);
                try
                {
                    return new RecoveryCard(new RecoveryCardPayload
                    {
                        Code = CardCode,
                        Version = 1,
                        RunId = runId,
                        SourceCommit = request.SourceCommit,
                        SourceTree = request.SourceTree,
                        ArtifactManifestSha256 = request.ArtifactManifestSha256,
                        ApprovalDigest = request.ApprovalDigest,
                        Revision = 0,
                        ForwardClosed = false,
                        ProtectedBaseline = Convert.ToBase64String(encrypted),
                        Steps = Operations.Select(operation => new RecoveryStep
                        {
                            Name = operation.Name,
                            InverseIntent = operation.InverseIntent,
                            State = NotStarted,
                            ObligationCreated = false,
                        }).ToList(),
                        RestorationSamples = [],
                    });
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(encrypted);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(canonical);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateBytes);
        }
    }

    internal void Begin(string operation)
    {
        RecoveryStep requested = Step(operation);
        if (requested.State == Started)
        {
            throw new GateS2Exception("forward_retry_forbidden");
        }
        if (Payload.Steps.Any(step => step.State == Started))
        {
            throw new GateS2Exception("operation_in_progress");
        }
        if (requested.State != NotStarted)
        {
            throw new GateS2Exception("invalid_transition");
        }

        int requestedIndex = Payload.Steps.IndexOf(requested);
        bool recoveryStarted = Payload.Steps.Skip(ForwardOperationCount)
            .Any(step => step.State != NotStarted);
        bool forwardUncertain = Payload.Steps.Take(ForwardOperationCount)
            .Any(step => step.State == OutcomeUnknown);
        if (requestedIndex < ForwardOperationCount)
        {
            if (Payload.ForwardClosed)
            {
                throw new GateS2Exception("forward_closed");
            }
            if (recoveryStarted)
            {
                throw new GateS2Exception("forward_after_recovery_forbidden");
            }
            if (forwardUncertain)
            {
                throw new GateS2Exception("forward_after_uncertain_forbidden");
            }
            if (Payload.Steps.Take(requestedIndex).Any(step => step.State != Completed))
            {
                throw new GateS2Exception("operation_out_of_order");
            }
        }
        else
        {
            RecoveryStep? currentRecovery = Payload.Steps.Skip(ForwardOperationCount)
                .FirstOrDefault(step => step.State == NotStarted);
            if (currentRecovery is null || currentRecovery.Name != operation)
            {
                throw new GateS2Exception("recovery_out_of_order");
            }
            Payload.ForwardClosed = true;
        }

        if (operation == "final_restoration" && UnresolvedObligations().Count != 0)
        {
            throw new GateS2Exception("unresolved_obligations");
        }

        if (requestedIndex >= ForwardOperationCount &&
            Payload.Steps.Take(ForwardOperationCount).Any(step => step.State == Started))
        {
            throw new GateS2Exception("started_step_requires_reconciliation");
        }
        if (IsWitnessed && operation is "wvac_audio_adjust" or "wvac_audio_restore" or "final_restoration" or
            "security_prepare" or "reboot_after_security_prepare" or "security_restore" or "reboot_after_security_restore")
        {
            var progress = ConsumeWitnessedRecoveryState(state => state.Progress);
            var now = DateTimeOffset.UtcNow;
            WriteWitnessedProgress(operation switch
            {
                "wvac_audio_adjust" => progress with { AudioAdjustStartedAtUtc = now },
                "wvac_audio_restore" => progress with { AudioRestoreStartedAtUtc = now },
                "final_restoration" => progress with { FinalStartedAtUtc = now },
                _ => progress with { SecurityStarts = [.. progress.SecurityStarts, new(operation, now)] },
            });
        }
        requested.State = Started;
        requested.ObligationCreated = false;
        requested.ProtectedEvidence = null;
    }

    internal void Complete(string operation, bool obligationCreated, string evidenceBase64)
    {
        RecoveryStep step = RequireStarted(operation);
        RecoveryOperationDefinition definition = Definition(operation);
        if (obligationCreated && !definition.MayCreateObligation)
        {
            throw new GateS2Exception("invalid_obligation");
        }
        step.ProtectedEvidence = ProtectEvidence(operation, obligationCreated, false,
            evidenceBase64);
        if (operation == "first_sound_test" && ReadFirstSoundVerdict() == "FAIL")
        {
            step.ProtectedEvidence = null;
            throw new GateS2Exception("first_sound_failure_requires_failed_state");
        }
        step.ObligationCreated = obligationCreated;
        if (operation != "final_restoration") step.State = Completed;
        if (IsWitnessed) ApplyWitnessedCompletion(operation);
    }

    internal void FailFirstSound(string evidenceBase64)
    {
        RecoveryStep step = RequireStarted("first_sound_test");
        step.ProtectedEvidence = ProtectEvidence(step.Name, false, false, evidenceBase64);
        if (ReadFirstSoundVerdict() != "FAIL")
        {
            step.ProtectedEvidence = null;
            throw new GateS2Exception("first_sound_failure_evidence_required");
        }
        step.State = Failed;
        step.ObligationCreated = false;
        Payload.ForwardClosed = true;
    }

    internal void Reconcile(string operation, string resolution, bool obligationCreated,
        string evidenceBase64)
    {
        RecoveryStep step = RequireStarted(operation);
        if (resolution == OutcomeUnknown)
        {
            if (!obligationCreated) throw new GateS2Exception("invalid_obligation");
            step.ProtectedEvidence = ProtectEvidence(operation, true, true, evidenceBase64);
            step.ObligationCreated = true;
            step.State = OutcomeUnknown;
            Payload.ForwardClosed = true;
            return;
        }
        if (resolution != Completed) throw new GateS2Exception("invalid_transition");
        Complete(operation, obligationCreated, evidenceBase64);
        Payload.ForwardClosed = true;
    }

    internal void RecordFirstSoundStop(string evidenceBase64)
    {
        _ = RequireStarted("first_sound_test");
        if (Payload.ProtectedFirstSoundStop is not null ||
            Payload.Steps.Take(5).Any(step => step.State != Completed))
            throw new GateS2Exception("first_sound_stop_state_invalid");
        string protectedEvidence = ProtectEvidence("first_sound_test", false, false, evidenceBase64);
        Payload.ProtectedFirstSoundStop = protectedEvidence;
        try { _ = ReadFirstSoundStop(); }
        catch { Payload.ProtectedFirstSoundStop = null; throw; }
    }

    internal PrivateFirstSoundStopV1? ReadFirstSoundStop()
    {
        if (Payload.ProtectedFirstSoundStop is null) return null;
        if (Payload.Steps[5].State == NotStarted ||
            Payload.Steps.Take(5).Any(step => step.State != Completed))
            throw new GateS2Exception("first_sound_stop_state_invalid");
        if (IsWitnessed) return ReadWitnessedFirstSoundStop();
        byte[] encrypted = DecodePrivate(Payload.ProtectedFirstSoundStop);
        byte[] clear = [];
        try
        {
            clear = CurrentUserDpapi.Unprotect(encrypted);
            PrivateStepEvidenceV1 evidence = PrivateRecoveryCodec.DecodeEvidence(clear,
                "first_sound_test", false, false, ReadPrivatePayload());
            PrivateFirstSoundStopV1 stop = evidence.FirstSoundStop
                ?? throw new GateS2Exception("first_sound_stop_evidence_required");
            bool exact = ConsumePrivateRecoveryState(state =>
                state.Evidence.TryGetValue("driver_install", out PrivateStepEvidenceV1? driver) &&
                driver.IsDriverExact() && driver.Selectors.DeviceInstanceId == stop.DeviceInstanceId &&
                driver.Selectors.PublishedInf == stop.PublishedInf);
            if (!exact) throw new GateS2Exception("first_sound_stop_selector_mismatch");
            return stop;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
            CryptographicOperations.ZeroMemory(encrypted);
        }
    }

    internal void AddRestorationSample(string digest)
    {
        if (IsWitnessed) throw new GateS2Exception("witnessed_typed_sample_required");
        RequireSha(digest);
        RecoveryStep final = Payload.Steps[^1];
        if (final.Name != "final_restoration" || final.State != Started ||
            final.ProtectedEvidence is null)
        {
            throw new GateS2Exception("restoration_not_complete");
        }
        if (Payload.RestorationSamples.Count >= 2)
        {
            throw new GateS2Exception("restoration_samples_complete");
        }
        if (Payload.RestorationSamples.Count == 1 &&
            !string.Equals(Payload.RestorationSamples[0], digest, StringComparison.Ordinal))
        {
            throw new GateS2Exception("restoration_samples_unstable");
        }
        Payload.RestorationSamples.Add(digest);
        if (Payload.RestorationSamples.Count == 2) final.State = Completed;
    }

    internal IReadOnlyList<string> UnresolvedObligations()
    {
        HashSet<string> unresolved = new(StringComparer.Ordinal);
        foreach (RecoveryStep step in Payload.Steps)
        {
            if (step.State is Started or OutcomeUnknown)
            {
                unresolved.Add(step.Name);
            }
            if (step.State == Completed && step.ObligationCreated)
            {
                unresolved.Add(step.Name);
            }
            if (step.State == Completed)
            {
                foreach (RecoveryOperationDefinition source in Operations.Where(
                             candidate => candidate.ResolvedBy == step.Name))
                {
                    unresolved.Remove(source.Name);
                }
            }
        }
        // Audio outcome remains unknown. Only the separate exact invocation stop obligation
        // closes; all driver/certificate/security/audio restoration obligations still apply.
        if (Payload.Steps[5].State == OutcomeUnknown && ReadFirstSoundStop() is not null)
            unresolved.Remove("first_sound_test");
        if (IsWitnessed && ConsumeWitnessedRecoveryState(state =>
            state.Progress.Attempts.Length > 0 && state.Progress.Restoration is null))
            unresolved.Add("wvac_audio_adjust");
        return unresolved.Order(StringComparer.Ordinal).ToArray();
    }

    internal bool CleanupAllowed =>
        Payload.ForwardClosed &&
        Payload.Steps.Take(ForwardOperationCount).All(step => step.State != Started) &&
        Payload.Steps.Skip(ForwardOperationCount).All(step => step.State == Completed) &&
        UnresolvedObligations().Count == 0 &&
        Payload.RestorationSamples.Count == 2 &&
        Payload.RestorationSamples[0] == Payload.RestorationSamples[1];

    // This card is recovery evidence only. It grants neither Owner approval nor mutation authority.
    internal object PublicSummary => new
    {
        runIdSha256 = Sha256Hex(Encoding.UTF8.GetBytes(Payload.RunId)),
        Payload.SourceCommit,
        Payload.SourceTree,
        Payload.ArtifactManifestSha256,
        Payload.ApprovalDigest,
        Payload.Revision,
        Payload.ForwardClosed,
        steps = Payload.Steps.Select(step => new
        {
            step.Name,
            step.State,
            obligationCreated = step.ObligationCreated,
        }),
        unresolvedObligationCount = UnresolvedObligations().Count,
        restorationSampleCount = Payload.RestorationSamples.Count,
        cleanupAllowed = CleanupAllowed,
        authority = "recovery_only_not_approval_or_mutation_authority",
    };

    internal void Validate()
    {
        if ((Payload.Code != CardCode || Payload.Version != 1) && !IsWitnessed || Payload.Revision < 0 ||
            RequireRunId(Payload.RunId) != Payload.RunId)
        {
            throw new GateS2Exception("card_invalid");
        }
        RequireGitObjectId(Payload.SourceCommit);
        RequireGitObjectId(Payload.SourceTree);
        RequireSha(Payload.ArtifactManifestSha256);
        RequireSha(Payload.ApprovalDigest);
        if (Payload.Steps.Count != Operations.Count || Payload.RestorationSamples.Count > 2)
        {
            throw new GateS2Exception("card_invalid");
        }
        for (int index = 0; index < Operations.Count; index++)
        {
            RecoveryStep step = Payload.Steps[index];
            RecoveryOperationDefinition definition = Operations[index];
            if (step.Name != definition.Name || step.InverseIntent != definition.InverseIntent ||
                step.State is not (NotStarted or Started or Completed or OutcomeUnknown or Failed) ||
                (step.State == Failed && (step.Name != "first_sound_test" ||
                    step.ObligationCreated || !Payload.ForwardClosed)) ||
                (step.ObligationCreated && !definition.MayCreateObligation &&
                 step.State != OutcomeUnknown))
            {
                throw new GateS2Exception("card_invalid");
            }
        }
        if (Payload.Steps.Count(step => step.State == Started) > 1)
        {
            throw new GateS2Exception("card_invalid");
        }
        ValidateForwardStateShape();
        ValidateRecoveryStateShape();
        foreach (RecoveryStep step in Payload.Steps)
        {
            if (step.State is NotStarted or Started)
            {
                bool finalAwaitingSamples = step.Name == "final_restoration" &&
                                            step.State == Started &&
                                            step.ProtectedEvidence is not null;
                if (step.ObligationCreated ||
                    (step.ProtectedEvidence is not null && !finalAwaitingSamples))
                {
                    throw new GateS2Exception("card_invalid");
                }
            }
            else if (step.ProtectedEvidence is null ||
                     (step.State == OutcomeUnknown && !step.ObligationCreated))
            {
                throw new GateS2Exception("card_invalid");
            }
        }
        if (Payload.Steps.Skip(ForwardOperationCount).Any(step => step.State != NotStarted) &&
            (!Payload.ForwardClosed ||
             Payload.Steps.Take(ForwardOperationCount).Any(step => step.State == Started)))
        {
            throw new GateS2Exception("card_invalid");
        }
        if (!Payload.ForwardClosed &&
            (Payload.Steps.Take(ForwardOperationCount).Any(step => step.State == OutcomeUnknown) ||
             Payload.Steps.Skip(ForwardOperationCount).Any(step => step.State != NotStarted)))
        {
            throw new GateS2Exception("card_invalid");
        }
        if ((Payload.RestorationSamples.Count == 1 &&
             Payload.Steps[^1].State != Started) ||
            (Payload.RestorationSamples.Count == 2 &&
             Payload.Steps[^1].State != Completed))
        {
            throw new GateS2Exception("card_invalid");
        }
        foreach (string digest in Payload.RestorationSamples) RequireSha(digest);
        if (IsWitnessed) _ = ConsumeWitnessedRecoveryState(static state => state.Payload.Version);
        else
        {
            if (Payload.ProtectedWitnessedProgress is not null) throw new GateS2Exception("card_invalid");
            _ = ConsumePrivateRecoveryState(static state => state.Payload.Version);
        }
        _ = ReadFirstSoundStop();
    }

    private void ValidateForwardStateShape()
    {
        bool terminalSeen = false;
        foreach (RecoveryStep step in Payload.Steps.Take(ForwardOperationCount))
        {
            if (!terminalSeen && step.State == Completed) continue;
            if (!terminalSeen && step.State is Started or OutcomeUnknown or Failed)
            {
                terminalSeen = true;
                continue;
            }
            if (step.State == NotStarted)
            {
                terminalSeen = true;
                continue;
            }
            throw new GateS2Exception("card_invalid");
        }
    }

    private void ValidateRecoveryStateShape()
    {
        bool notStartedSeen = false;
        bool startedSeen = false;
        foreach (RecoveryStep step in Payload.Steps.Skip(ForwardOperationCount))
        {
            if (step.State == NotStarted)
            {
                notStartedSeen = true;
                continue;
            }
            if (notStartedSeen || startedSeen ||
                step.State is not (Completed or OutcomeUnknown or Started))
            {
                throw new GateS2Exception("card_invalid");
            }
            if (step.State == Started) startedSeen = true;
        }
    }

    private RecoveryStep RequireStarted(string operation)
    {
        RecoveryStep step = Step(operation);
        if (step.State != Started) throw new GateS2Exception("invalid_transition");
        return step;
    }

    private RecoveryStep Step(string operation) =>
        Payload.Steps.SingleOrDefault(candidate => candidate.Name == operation)
        ?? throw new GateS2Exception("unknown_operation");

    private static RecoveryOperationDefinition Definition(string operation) =>
        Operations.SingleOrDefault(candidate => candidate.Name == operation)
        ?? throw new GateS2Exception("unknown_operation");

    private string ProtectEvidence(string operation, bool obligationCreated, bool outcomeUnknown,
        string evidenceBase64)
    {
        if (IsWitnessed) return ProtectWitnessedEvidence(operation, obligationCreated, outcomeUnknown, evidenceBase64);
        byte[] evidence = DecodePrivate(evidenceBase64);
        try
        {
            PrivateRecoveryPayloadV1 payload = ReadPrivatePayload();
            PrivateStepEvidenceV1 typed = PrivateRecoveryCodec.DecodeEvidence(evidence,
                operation, obligationCreated, outcomeUnknown, payload);
            byte[] canonical = PrivateRecoveryCodec.EncodeCanonical(typed);
            try
            {
                byte[] encrypted = CurrentUserDpapi.Protect(canonical);
                try { return Convert.ToBase64String(encrypted); }
                finally { CryptographicOperations.ZeroMemory(encrypted); }
            }
            finally { CryptographicOperations.ZeroMemory(canonical); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(evidence);
        }
    }

    internal T ConsumePrivateRecoveryState<T>(Func<PrivateRecoveryStateV1, T> consumer)
    {
        if (IsWitnessed) throw new GateS2Exception("legacy_private_payload_required");
        PrivateRecoveryPayloadV1 payload = ReadPrivatePayload();
        Dictionary<string, PrivateStepEvidenceV1> evidence = new(StringComparer.Ordinal);
        foreach (RecoveryStep step in Payload.Steps.Where(step => step.ProtectedEvidence is not null))
        {
            byte[] encrypted = DecodePrivate(step.ProtectedEvidence!);
            byte[] clear = [];
            try
            {
                clear = CurrentUserDpapi.Unprotect(encrypted);
                bool outcomeUnknown = step.State == OutcomeUnknown;
                PrivateStepEvidenceV1 decoded = PrivateRecoveryCodec.DecodeEvidence(clear, step.Name,
                    step.ObligationCreated, outcomeUnknown, payload);
                if (decoded.FirstSoundStop is not null)
                    throw new GateS2Exception("first_sound_stop_requires_separate_evidence");
                if (step.State == Failed && decoded.FirstSound?.Verdict != "FAIL" ||
                    step.State == Completed && decoded.FirstSound?.Verdict == "FAIL")
                    throw new GateS2Exception("first_sound_state_evidence_mismatch");
                evidence.Add(step.Name, decoded);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(clear);
                CryptographicOperations.ZeroMemory(encrypted);
            }
        }
        if (evidence.TryGetValue("wvac_audio_adjust", out PrivateStepEvidenceV1? audio) &&
            audio.Selectors.AudioEndpointId is not null)
        {
            if (!evidence.TryGetValue("driver_install", out PrivateStepEvidenceV1? driver) ||
                driver.Selectors.TargetEndpointIds is null ||
                !driver.Selectors.TargetEndpointIds.Contains(audio.Selectors.AudioEndpointId,
                    StringComparer.Ordinal))
            {
                throw new GateS2Exception("private_selector_binding_invalid");
            }
        }
        return consumer(new PrivateRecoveryStateV1(payload, evidence));
    }

    private PrivateRecoveryPayloadV1 ReadPrivatePayload()
    {
        byte[] encrypted = DecodePrivate(Payload.ProtectedBaseline);
        byte[] clear = [];
        try
        {
            clear = CurrentUserDpapi.Unprotect(encrypted);
            return PrivateRecoveryCodec.DecodePayload(clear, Payload.RunId, Payload.SourceCommit,
                Payload.SourceTree, Payload.ArtifactManifestSha256, Payload.ApprovalDigest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
            CryptographicOperations.ZeroMemory(encrypted);
        }
    }

    internal static byte[] DecodePrivate(string encoded)
    {
        if (string.IsNullOrEmpty(encoded) || encoded.Length > 350_000)
        {
            throw new GateS2Exception("invalid_request");
        }
        try
        {
            byte[] bytes = Convert.FromBase64String(encoded);
            if (bytes.Length == 0 || bytes.Length > 256 * 1024)
            {
                CryptographicOperations.ZeroMemory(bytes);
                throw new GateS2Exception("invalid_request");
            }
            return bytes;
        }
        catch (FormatException)
        {
            throw new GateS2Exception("invalid_request");
        }
    }

    internal static string RequireRunId(string value)
    {
        if (!Guid.TryParseExact(value, "D", out Guid parsed) || parsed == Guid.Empty)
        {
            throw new GateS2Exception("invalid_run_id");
        }
        string canonical = parsed.ToString("D");
        if (!string.Equals(value, canonical, StringComparison.Ordinal))
        {
            throw new GateS2Exception("invalid_run_id");
        }
        return canonical;
    }

    internal static void RequireSha(string value)
    {
        if (!Regex.IsMatch(value ?? string.Empty, "^[0-9a-f]{64}$", RegexOptions.CultureInvariant))
        {
            throw new GateS2Exception("invalid_sha256");
        }
    }

    internal static void RequireGitObjectId(string value)
    {
        if (!Regex.IsMatch(value ?? string.Empty, "^[0-9a-f]{40}$",
                RegexOptions.CultureInvariant))
        {
            throw new GateS2Exception("invalid_git_object_id");
        }
    }

    internal static string Sha256Hex(ReadOnlySpan<byte> value) =>
        Convert.ToHexString(SHA256.HashData(value)).ToLowerInvariant();
}

internal sealed record CardInitRequest(string RunId, string SourceCommit, string SourceTree,
    string ArtifactManifestSha256, string ApprovalDigest, string PrivateRecoveryPayloadBase64);
internal sealed record CardRunRequest(string RunId);
internal sealed record CardBeginRequest(string RunId, string Operation);
internal sealed record CardCompleteRequest(string RunId, string Operation,
    bool ObligationCreated, string PrivateEvidenceBase64);
internal sealed record CardReconcileRequest(string RunId, string Operation, string Resolution,
    bool ObligationCreated, string PrivateEvidenceBase64);
internal sealed record CardRestorationSampleRequest(string RunId, string Digest);

internal sealed class RecoveryCardStore
{
    private const string CardFileName = "recovery-card.json";
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    private readonly string _root;

    internal bool IsSyntheticTestStore => _root.StartsWith(
        Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar) +
        Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) &&
        Path.GetFileName(_root).StartsWith("wvac-s2-synthetic-", StringComparison.Ordinal);

    internal string RootForSoftwareVerification => IsSyntheticTestStore ? _root :
        throw new GateS2Exception("unsafe_synthetic_root");

    internal RecoveryCardStore(string root)
    {
        _root = Path.GetFullPath(root);
        PathGuard.RequireNoReparseComponents(_root);
    }

    internal static RecoveryCardStore Production()
    {
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(local)) throw new GateS2Exception("storage_failure");
        return new RecoveryCardStore(Path.Combine(local, "WvacTest", "first-sound"));
    }

    internal RecoveryCardLease AcquireLease(string runId) => new(runId);

    internal void Create(RecoveryCard card)
    {
        string directory = DirectoryFor(card.Payload.RunId);
        if (Directory.Exists(directory) || File.Exists(directory))
        {
            throw new GateS2Exception("card_already_exists");
        }
        EnsureProtectedPath(directory);
        Save(card, replace: false);
    }

    internal RecoveryCard Load(string runId)
    {
        runId = RecoveryCard.RequireRunId(runId);
        string directory = DirectoryFor(runId);
        string cardPath = Path.Combine(directory, CardFileName);
        PathGuard.RequireNoReparseComponents(cardPath);
        if (!Directory.Exists(directory) || !File.Exists(cardPath))
        {
            throw new GateS2Exception("card_not_found");
        }
        ProtectedAcl.VerifyDirectory(_root);
        ProtectedAcl.VerifyDirectory(directory);
        ProtectedAcl.VerifyFile(cardPath);
        string[] entries = Directory.GetFileSystemEntries(directory);
        if (entries.Length != 1 || !string.Equals(Path.GetFileName(entries[0]), CardFileName,
                StringComparison.Ordinal))
        {
            throw new GateS2Exception("unsafe_storage");
        }
        byte[] bytes = File.ReadAllBytes(cardPath);
        if (bytes.Length == 0 || bytes.Length > 1024 * 1024)
        {
            throw new GateS2Exception("card_invalid");
        }
        RecoveryCardEnvelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<RecoveryCardEnvelope>(bytes, JsonOptions);
        }
        catch (JsonException)
        {
            throw new GateS2Exception("card_invalid");
        }
        if (envelope?.Payload is null || envelope.PayloadSha256 is null)
        {
            throw new GateS2Exception("card_invalid");
        }
        byte[] payloadBytes = JsonSerializer.SerializeToUtf8Bytes(envelope.Payload, JsonOptions);
        string digest = RecoveryCard.Sha256Hex(payloadBytes);
        CryptographicOperations.ZeroMemory(payloadBytes);
        if (!string.Equals(digest, envelope.PayloadSha256, StringComparison.Ordinal))
        {
            throw new GateS2Exception("card_hash_mismatch");
        }
        RecoveryCard card = new(envelope.Payload);
        if (card.Payload.RunId != runId) throw new GateS2Exception("card_invalid");
        return card;
    }

    internal void Save(RecoveryCard card, bool replace = true)
    {
        card.Validate();
        string directory = DirectoryFor(card.Payload.RunId);
        string destination = Path.Combine(directory, CardFileName);
        PathGuard.RequireNoReparseComponents(directory);
        ProtectedAcl.VerifyDirectory(_root);
        ProtectedAcl.VerifyDirectory(directory);
        if (replace)
        {
            RecoveryCard current = Load(card.Payload.RunId);
            if (current.Payload.Revision != card.Payload.Revision)
            {
                throw new GateS2Exception("stale_card_revision");
            }
            try { card.Payload.Revision = checked(card.Payload.Revision + 1); }
            catch (OverflowException) { throw new GateS2Exception("card_invalid"); }
        }
        else if (card.Payload.Revision != 0)
        {
            throw new GateS2Exception("card_invalid");
        }
        byte[] payloadBytes = JsonSerializer.SerializeToUtf8Bytes(card.Payload, JsonOptions);
        RecoveryCardEnvelope envelope = new()
        {
            Payload = card.Payload,
            PayloadSha256 = RecoveryCard.Sha256Hex(payloadBytes),
        };
        CryptographicOperations.ZeroMemory(payloadBytes);
        byte[] envelopeBytes = JsonSerializer.SerializeToUtf8Bytes(envelope, JsonOptions);
        string temporary = Path.Combine(directory,
            $".recovery-card.{Guid.NewGuid():N}.tmp");
        try
        {
            using (FileStream stream = new(temporary, FileMode.CreateNew, FileAccess.Write,
                       FileShare.None, 4096, FileOptions.WriteThrough))
            {
                stream.Write(envelopeBytes);
                stream.Flush(true);
            }
            ProtectedAcl.ProtectFile(temporary);
            AtomicFile.MoveWriteThrough(temporary, destination, replace);
            ProtectedAcl.VerifyFile(destination);
            RecoveryCard readBack = Load(card.Payload.RunId);
            if (readBack.Payload.Revision != card.Payload.Revision)
            {
                throw new GateS2Exception("storage_failure");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(envelopeBytes);
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    internal void Cleanup(RecoveryCard card)
    {
        if (!card.CleanupAllowed) throw new GateS2Exception("cleanup_forbidden");
        string directory = DirectoryFor(card.Payload.RunId);
        string cardPath = Path.Combine(directory, CardFileName);
        string[] entries = Directory.GetFileSystemEntries(directory);
        if (entries.Length != 1 || !string.Equals(entries[0], cardPath,
                StringComparison.OrdinalIgnoreCase))
        {
            throw new GateS2Exception("cleanup_allowlist_failure");
        }
        File.Delete(cardPath);
        if (File.Exists(cardPath)) throw new GateS2Exception("cleanup_readback_failure");
        Directory.Delete(directory, false);
        if (Directory.Exists(directory)) throw new GateS2Exception("cleanup_readback_failure");
    }

    private string DirectoryFor(string runId)
    {
        string directory = Path.GetFullPath(Path.Combine(_root,
            RecoveryCard.RequireRunId(runId)));
        string prefix = _root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        if (!directory.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            throw new GateS2Exception("unsafe_storage");
        }
        return directory;
    }

    private void EnsureProtectedPath(string runDirectory)
    {
        string? existingParent = _root;
        while (existingParent is not null && !Directory.Exists(existingParent))
        {
            existingParent = Directory.GetParent(existingParent)?.FullName;
        }
        if (existingParent is null) throw new GateS2Exception("storage_failure");
        PathGuard.RequireNoReparseComponents(existingParent);
        if (!Directory.Exists(_root))
        {
            Directory.CreateDirectory(_root);
            ProtectedAcl.ProtectDirectory(_root);
        }
        else
        {
            ProtectedAcl.VerifyDirectory(_root);
        }
        Directory.CreateDirectory(runDirectory);
        ProtectedAcl.ProtectDirectory(runDirectory);
    }
}
