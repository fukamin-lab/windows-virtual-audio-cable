using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// A separate recovery format. These values bind observations; they issue no approval.
internal sealed record WitnessedSecurityBaseline(string BootIdentity, string BitLockerVolumeIdentity,
    string BitLockerProtection, string BitLockerVolumeStatus, string BitLockerLockStatus,
    int BitLockerEncryptionPercentage, bool SecureBoot, bool BcdTestSigning,
    bool BcdNoIntegrityChecks, bool RuntimeTestSigning, bool HvciConfigured, bool HvciRunning,
    bool KmciEnabled, bool KmciStrict, bool KmciAudit)
{
    internal void Validate()
    {
        PrivateRecoveryCodec.RequirePrivateString(BootIdentity, 256);
        PrivateRecoveryCodec.RequirePrivateString(BitLockerVolumeIdentity, 256);
        if (BitLockerProtection is not ("on" or "off") || BitLockerVolumeStatus != "FullyEncrypted" ||
            BitLockerLockStatus != "Unlocked" || BitLockerEncryptionPercentage != 100 ||
            BcdNoIntegrityChecks || !KmciEnabled || !KmciStrict || KmciAudit)
            throw new GateS2Exception("witnessed_security_invalid");
    }
    internal bool SameRestoredState(WitnessedSecurityBaseline other) => this with
        { BootIdentity = other.BootIdentity } == other;
}
internal sealed record WitnessedDefaultRole(string Flow, string Role, string EndpointId);
internal sealed record WitnessedOrdinaryControl(string EndpointId, double Volume, bool Muted);
internal sealed record WitnessedAudioBaseline(WitnessedDefaultRole[] DefaultRoles,
    WitnessedOrdinaryControl[] OrdinaryControls)
{
    internal void Validate()
    {
        string[] expected = ["playback:console", "playback:multimedia", "playback:communications",
            "recording:console", "recording:multimedia", "recording:communications"];
        if (DefaultRoles is null || OrdinaryControls is null || DefaultRoles.Length != 6 ||
            OrdinaryControls.Length is < 1 or > 512) throw new GateS2Exception("witnessed_audio_invalid");
        HashSet<string> roles = new(StringComparer.Ordinal), ids = new(StringComparer.Ordinal);
        foreach (var role in DefaultRoles)
        {
            if (role is null || !roles.Add(role.Flow + ":" + role.Role))
                throw new GateS2Exception("witnessed_audio_invalid");
            PrivateRecoveryCodec.RequirePrivateString(role.EndpointId, 512);
        }
        foreach (var control in OrdinaryControls)
        {
            if (control is null || !ids.Add(control.EndpointId)) throw new GateS2Exception("witnessed_audio_invalid");
            PrivateRecoveryCodec.RequirePrivateString(control.EndpointId, 512);
            WitnessedRecoveryCodec.RequireVolume(control.Volume);
        }
        if (!roles.SetEquals(expected) || DefaultRoles.Any(role => !ids.Contains(role.EndpointId)))
            throw new GateS2Exception("witnessed_audio_invalid");
    }
    internal bool SameState(WitnessedAudioBaseline other) =>
        DefaultRoles.OrderBy(x => x.Flow + ":" + x.Role, StringComparer.Ordinal).SequenceEqual(
            other.DefaultRoles.OrderBy(x => x.Flow + ":" + x.Role, StringComparer.Ordinal)) &&
        OrdinaryControls.OrderBy(x => x.EndpointId, StringComparer.Ordinal).SequenceEqual(
            other.OrdinaryControls.OrderBy(x => x.EndpointId, StringComparer.Ordinal));
}
internal sealed record WitnessedScopeBinding(string EvidenceSha256, string ScopeSha256);
internal sealed record WitnessedRecoveryAccess(string VolumeIdentity, DateTimeOffset ObservedAtUtc,
    string EvidenceSha256, string Method);
internal sealed record WitnessedPreparationObservation(string SampleId, DateTimeOffset CapturedAtUtc,
    WitnessedSecurityBaseline Security, WitnessedAudioBaseline Audio);
internal sealed record WitnessedPreparationPair(WitnessedPreparationObservation First,
    WitnessedPreparationObservation Second, WitnessedRecoveryAccess RecoveryAccess);
internal sealed record WitnessedSecurityObservation(string SampleId, DateTimeOffset CapturedAtUtc,
    WitnessedSecurityBaseline State);
internal sealed record WitnessedSecurityStepStart(string Operation, DateTimeOffset StartedAtUtc);
internal sealed record WitnessedRecoveryPayload(string Code, int Version, string RunId,
    string ToolingCommit, string ToolingTree, string DriverCommit, string DriverTree,
    string ManifestSha256, string CandidateBindingSha256, string ProcessBindingSha256, WitnessedScopeBinding Scope,
    WitnessedPreparationPair Preparation, PrivatePlannedSelectorsV1 PlannedSelectors)
{
    internal const string PayloadCode = "WVAC_WITNESSED_PRIVATE_RECOVERY_V1";
    internal void Validate(RecoveryCardPayload card)
    {
        if (Code != PayloadCode || Version != 1 || RunId != card.RunId ||
            ToolingCommit != card.SourceCommit || ToolingTree != card.SourceTree ||
            ManifestSha256 != card.ArtifactManifestSha256 || Scope is null ||
            Scope.ScopeSha256 != card.ApprovalDigest || DriverCommit != WitnessedArtifactCandidateProfile.DriverSourceCommit ||
            DriverTree != WitnessedArtifactCandidateProfile.DriverSourceTree ||
            ManifestSha256 != WitnessedArtifactCandidateProfile.ManifestSha256)
            throw new GateS2Exception("witnessed_payload_binding_invalid");
        RecoveryCard.RequireSha(Scope.EvidenceSha256);
        RecoveryCard.RequireSha(ProcessBindingSha256);
        if (CandidateBindingSha256 != WitnessedRecoveryMaterializer.CandidateBinding(
            new(ToolingCommit, ToolingTree))) throw new GateS2Exception("witnessed_candidate_binding_invalid");
        if (Scope.ScopeSha256 != WitnessedRecoveryMaterializer.ScopeBinding(RunId,
            ToolingCommit, ToolingTree, CandidateBindingSha256, ProcessBindingSha256, Scope.EvidenceSha256))
            throw new GateS2Exception("witnessed_scope_binding_invalid");
        PlannedSelectors.Validate(RunId);
        RequirePair(Preparation, requireFresh: false);
    }
    internal static void RequirePair(WitnessedPreparationPair pair, bool requireFresh)
    {
        if (pair is null || pair.First is null || pair.Second is null || pair.RecoveryAccess is null)
            throw new GateS2Exception("witnessed_pair_invalid");
        var first = pair.First; var second = pair.Second; var access = pair.RecoveryAccess;
        RecoveryCard.RequireRunId(first.SampleId); RecoveryCard.RequireRunId(second.SampleId);
        if (first.Security is null || second.Security is null || first.Audio is null || second.Audio is null)
            throw new GateS2Exception("witnessed_pair_invalid");
        first.Security.Validate(); second.Security.Validate(); first.Audio.Validate(); second.Audio.Validate();
        RecoveryCard.RequireSha(access.EvidenceSha256);
        if (first.SampleId == second.SampleId || second.CapturedAtUtc <= first.CapturedAtUtc ||
            first.Security != second.Security || !first.Audio.SameState(second.Audio) ||
            !first.Security.SecureBoot || first.Security.BcdTestSigning || first.Security.RuntimeTestSigning ||
            first.Security.BitLockerProtection != "on" || access.VolumeIdentity != first.Security.BitLockerVolumeIdentity ||
            access.Method != "owner_confirmed_access" || access.ObservedAtUtc > second.CapturedAtUtc ||
            access.ObservedAtUtc < first.CapturedAtUtc.AddMinutes(-5))
            throw new GateS2Exception("witnessed_pair_invalid");
        if (requireFresh)
        {
            WitnessedRecoveryCodec.RequireFresh(first.CapturedAtUtc);
            WitnessedRecoveryCodec.RequireFresh(second.CapturedAtUtc);
            WitnessedRecoveryCodec.RequireFresh(access.ObservedAtUtc);
        }
    }
    public override string ToString() => nameof(WitnessedRecoveryPayload);
}
internal sealed record WitnessedTargetControl(string Role, string EndpointId, string IdentitySha256,
    double Volume, bool Muted)
{
    internal static readonly string[] Roles = ["a_playback", "a_recording", "b_playback", "b_recording"];
    internal void Validate()
    {
        if (!Roles.Contains(Role, StringComparer.Ordinal)) throw new GateS2Exception("witnessed_target_invalid");
        PrivateRecoveryCodec.RequirePrivateString(EndpointId, 512);
        RecoveryCard.RequireSha(IdentitySha256); WitnessedRecoveryCodec.RequireVolume(Volume);
    }
    internal bool SameBinding(WitnessedTargetControl other) =>
        Role == other.Role && EndpointId == other.EndpointId && IdentitySha256 == other.IdentitySha256;
    internal static void RequireFour(WitnessedTargetControl[] values, WitnessedAudioBaseline ordinary)
    {
        if (values is null || values.Length != 4) throw new GateS2Exception("witnessed_target_invalid");
        foreach (var value in values)
        {
            if (value is null) throw new GateS2Exception("witnessed_target_invalid");
            value.Validate();
        }
        if (!values.Select(x => x.Role).ToHashSet(StringComparer.Ordinal).SetEquals(Roles) ||
            values.Select(x => x.EndpointId).Distinct(StringComparer.Ordinal).Count() != 4 ||
            values.Select(x => x.IdentitySha256).Distinct(StringComparer.Ordinal).Count() != 4 ||
            values.Any(x => ordinary.OrdinaryControls.Any(o => o.EndpointId == x.EndpointId)))
            throw new GateS2Exception("witnessed_target_invalid");
    }
}
internal sealed record WitnessedCertificateOwnership(string Thumbprint, string DerSha256,
    string PublicKeySha256, string KeyName);
internal sealed record WitnessedDriverOwnership(string DeviceInstanceId, string PublishedInf,
    string InstalledInfSha256, string SignedSysSha256, string SignedCatSha256,
    string SignatureEvidenceSha256, WitnessedTargetControl[] Targets);
internal sealed record WitnessedTargetObservation(string SampleId, DateTimeOffset CapturedAtUtc,
    WitnessedTargetControl[] Controls);
internal sealed record WitnessedFinalSample(string Code, string RunId, string ToolingCommit,
    string ToolingTree, string ManifestSha256, string ScopeSha256, string SampleId, int CaptureIndex,
    DateTimeOffset CapturedAtUtc, WitnessedSecurityBaseline Security, WitnessedAudioBaseline Audio,
    bool ExactRootAbsent, bool ExactPackageAbsent, bool ServiceAbsent, bool ExactCertificateAbsent,
    bool ExactKeyAbsent, bool SignedStageAbsent, bool OrdinaryUseObserved, string OrdinaryUseObservationId)
{
    internal const string SampleCode = "WVAC_WITNESSED_FINAL_SAMPLE_V1";
    internal void Validate(WitnessedRecoveryPayload payload)
    {
        if (Code != SampleCode || RunId != payload.RunId || ToolingCommit != payload.ToolingCommit ||
            ToolingTree != payload.ToolingTree || ManifestSha256 != payload.ManifestSha256 ||
            ScopeSha256 != payload.Scope.ScopeSha256 || CaptureIndex is < 0 or > 2 ||
            !ExactRootAbsent || !ExactPackageAbsent || !ServiceAbsent || !ExactCertificateAbsent ||
            !ExactKeyAbsent || !SignedStageAbsent || !OrdinaryUseObserved)
            throw new GateS2Exception("witnessed_restoration_invalid");
        RecoveryCard.RequireRunId(SampleId); RecoveryCard.RequireRunId(OrdinaryUseObservationId);
        if (CapturedAtUtc == default || CapturedAtUtc.Offset != TimeSpan.Zero || Security is null || Audio is null)
            throw new GateS2Exception("witnessed_restoration_invalid");
        Security.Validate(); Audio.Validate();
        if (!payload.Preparation.First.Security.SameRestoredState(Security) ||
            !payload.Preparation.First.Audio.SameState(Audio))
            throw new GateS2Exception("witnessed_restoration_invalid");
    }
    internal string StableDigest() => WitnessedRecoveryCodec.Digest(new
    {
        Security,
        defaultRoles = Audio.DefaultRoles.OrderBy(x => x.Flow + ":" + x.Role, StringComparer.Ordinal),
        ordinaryControls = Audio.OrdinaryControls.OrderBy(x => x.EndpointId, StringComparer.Ordinal),
        ExactRootAbsent, ExactPackageAbsent, ServiceAbsent, ExactCertificateAbsent,
        ExactKeyAbsent, SignedStageAbsent, OrdinaryUseObserved,
    });
}
internal sealed record WitnessedDriverAbsence(string SampleId, DateTimeOffset CapturedAtUtc,
    string DeviceInstanceId, string PublishedInf, string InstalledInfSha256, bool RootAbsent,
    bool PublishedInfAbsent, bool TargetResidueAbsent, bool PendingReboot);
internal sealed record WitnessedCertificateAbsence(string SampleId, DateTimeOffset CapturedAtUtc,
    string Thumbprint, string DerSha256, string PublicKeySha256, string KeyName,
    bool AllThreeStoresAbsent, bool ExactKeyAbsent);
internal sealed record WitnessedStepEvidence(string Code, int Version, string RunId,
    string ToolingCommit, string ToolingTree, string ManifestSha256, string ScopeSha256,
    string Operation, string ReadbackSha256, WitnessedSecurityObservation? Security,
    WitnessedCertificateOwnership? Certificate, WitnessedDriverOwnership? Driver,
    WitnessedTargetObservation? Targets, PrivateFirstSoundResultV1? FirstSound,
    PrivateFirstSoundStopV1? Stop, WitnessedFinalSample? Final,
    WitnessedDriverAbsence? DriverAbsence, WitnessedCertificateAbsence? CertificateAbsence,
    bool NoMutationRequired)
{
    internal const string EvidenceCode = "WVAC_WITNESSED_STEP_EVIDENCE_V1";
    internal void Validate(WitnessedRecoveryPayload payload, string operation,
        bool obligation, bool unknown)
    {
        if (Code != EvidenceCode || Version != 1 || RunId != payload.RunId ||
            ToolingCommit != payload.ToolingCommit || ToolingTree != payload.ToolingTree ||
            ManifestSha256 != payload.ManifestSha256 || ScopeSha256 != payload.Scope.ScopeSha256 ||
            Operation != operation) throw new GateS2Exception("witnessed_evidence_invalid");
        RecoveryCard.RequireSha(ReadbackSha256);
        if ((Security is not null && operation is not ("security_prepare" or "reboot_after_security_prepare" or
                "security_restore" or "reboot_after_security_restore")) ||
            (Certificate is not null && operation != "certificate_create") ||
            (Driver is not null && operation != "driver_install") ||
            (Targets is not null && operation is not ("wvac_audio_adjust" or "wvac_audio_restore")) ||
            ((FirstSound is not null || Stop is not null) && operation != "first_sound_test") ||
            (Final is not null && operation != "final_restoration") ||
            (DriverAbsence is not null && operation != "driver_uninstall") ||
            (CertificateAbsence is not null && operation != "certificate_cleanup") ||
            (NoMutationRequired && operation is not ("wvac_audio_restore" or "driver_uninstall" or "certificate_cleanup")))
            throw new GateS2Exception("witnessed_evidence_invalid");
        if (Security is not null)
        {
            RecoveryCard.RequireRunId(Security.SampleId);
            if (Security.CapturedAtUtc == default || Security.CapturedAtUtc.Offset != TimeSpan.Zero || Security.State is null)
                throw new GateS2Exception("witnessed_security_observation_invalid");
            Security.State.Validate();
        }
        if (Security is not null && operation is "security_prepare" or "reboot_after_security_prepare")
        {
            var baseline = payload.Preparation.First.Security;
            var observed = Security.State;
            if (observed.SecureBoot || !observed.BcdTestSigning || observed.BitLockerProtection != "off" ||
                observed.BitLockerVolumeIdentity != baseline.BitLockerVolumeIdentity ||
                observed.HvciConfigured != baseline.HvciConfigured || observed.HvciRunning != baseline.HvciRunning ||
                operation == "security_prepare" && (observed.RuntimeTestSigning != baseline.RuntimeTestSigning ||
                    observed.BootIdentity != baseline.BootIdentity) ||
                operation == "reboot_after_security_prepare" && (!observed.RuntimeTestSigning ||
                    observed.BootIdentity == baseline.BootIdentity))
                throw new GateS2Exception("witnessed_security_postcondition_missing");
        }
        if (Certificate is not null)
        {
            if (!Regex.IsMatch(Certificate.Thumbprint ?? "", "^[0-9A-F]{40}$") ||
                Certificate.KeyName != payload.PlannedSelectors.CertificateKeyContainerName)
                throw new GateS2Exception("witnessed_certificate_invalid");
            RecoveryCard.RequireSha(Certificate.DerSha256); RecoveryCard.RequireSha(Certificate.PublicKeySha256);
        }
        if (Driver is not null)
        {
            if (Driver.DeviceInstanceId != payload.PlannedSelectors.DeviceInstanceId ||
                !Regex.IsMatch(Driver.PublishedInf ?? "", "^oem[0-9]{1,6}\\.inf$") ||
                Driver.InstalledInfSha256 != WitnessedArtifactCandidateProfile.Files.Single(file =>
                    file.Path == "driver/out/package/Release/Package/VirtualAudioCable.inf").Sha256)
                throw new GateS2Exception("witnessed_driver_invalid");
            RecoveryCard.RequireSha(Driver.SignedSysSha256); RecoveryCard.RequireSha(Driver.SignedCatSha256);
            RecoveryCard.RequireSha(Driver.SignatureEvidenceSha256);
            WitnessedTargetControl.RequireFour(Driver.Targets, payload.Preparation.First.Audio);
        }
        if (Targets is not null)
        {
            RecoveryCard.RequireRunId(Targets.SampleId);
            WitnessedTargetControl.RequireFour(Targets.Controls, payload.Preparation.First.Audio);
        }
        if (FirstSound is not null)
        {
            if (obligation || unknown || Stop is not null) throw new GateS2Exception("witnessed_evidence_invalid");
            FirstSound.Validate(ReadbackSha256);
        }
        if (Stop is not null)
        {
            if (obligation || unknown || FirstSound is not null) throw new GateS2Exception("witnessed_evidence_invalid");
            Stop.Validate(ReadbackSha256);
        }
        if (DriverAbsence is not null)
        {
            RecoveryCard.RequireRunId(DriverAbsence.SampleId);
            if (DriverAbsence.DeviceInstanceId != payload.PlannedSelectors.DeviceInstanceId ||
                !Regex.IsMatch(DriverAbsence.PublishedInf ?? "", "^oem[0-9]{1,6}\\.inf$") ||
                !DriverAbsence.RootAbsent || !DriverAbsence.PublishedInfAbsent ||
                !DriverAbsence.TargetResidueAbsent || DriverAbsence.PendingReboot)
                throw new GateS2Exception("witnessed_driver_absence_invalid");
            RecoveryCard.RequireSha(DriverAbsence.InstalledInfSha256);
        }
        if (CertificateAbsence is not null)
        {
            RecoveryCard.RequireRunId(CertificateAbsence.SampleId);
            if (CertificateAbsence.KeyName != payload.PlannedSelectors.CertificateKeyContainerName ||
                !Regex.IsMatch(CertificateAbsence.Thumbprint ?? "", "^[0-9A-F]{40}$") ||
                !CertificateAbsence.AllThreeStoresAbsent || !CertificateAbsence.ExactKeyAbsent)
                throw new GateS2Exception("witnessed_certificate_absence_invalid");
            RecoveryCard.RequireSha(CertificateAbsence.DerSha256);
            RecoveryCard.RequireSha(CertificateAbsence.PublicKeySha256);
        }
        Final?.Validate(payload);
        if (NoMutationRequired && (obligation || unknown || Security is not null || Certificate is not null ||
            Driver is not null || Targets is not null || FirstSound is not null || Stop is not null ||
            Final is not null || DriverAbsence is not null || CertificateAbsence is not null))
            throw new GateS2Exception("witnessed_no_mutation_invalid");
        if (unknown) return;
        bool required = NoMutationRequired || operation switch
        {
            "security_prepare" => obligation && Security is not null,
            "reboot_after_security_prepare" => !obligation && Security is not null,
            "certificate_create" => obligation && Certificate is not null,
            "driver_install" => obligation && Driver is not null,
            "wvac_audio_adjust" => obligation && Targets is not null,
            "first_sound_test" => !obligation && (FirstSound is not null || Stop is not null),
            "wvac_audio_restore" => !obligation && Targets is not null,
            "security_restore" => !obligation && Security is not null && payload.Preparation.First.Security ==
                Security.State with { BootIdentity = payload.Preparation.First.Security.BootIdentity,
                    RuntimeTestSigning = payload.Preparation.First.Security.RuntimeTestSigning },
            "reboot_after_security_restore" => !obligation && Security is not null &&
                payload.Preparation.First.Security.SameRestoredState(Security.State),
            "final_restoration" => !obligation && Final is not null,
            "driver_uninstall" => !obligation && DriverAbsence is not null,
            "certificate_cleanup" => !obligation && CertificateAbsence is not null,
            _ => false,
        };
        if (!required) throw new GateS2Exception("witnessed_postcondition_missing");
    }
    public override string ToString() => nameof(WitnessedStepEvidence);
}
internal sealed record WitnessedControlAttempt(string Role, string Component, string Direction,
    string AttemptId, DateTimeOffset StartedAtUtc, string State,
    WitnessedTargetControl Desired, WitnessedTargetObservation? Readback);
internal sealed record WitnessedProgress(string Code, string RunId, WitnessedTargetControl[] Baselines,
    string? BaselineSampleId, DateTimeOffset? BaselineCapturedAtUtc,
    DateTimeOffset? AudioAdjustStartedAtUtc, DateTimeOffset? AudioRestoreStartedAtUtc,
    WitnessedSecurityStepStart[] SecurityStarts,
    WitnessedControlAttempt[] Attempts, WitnessedTargetObservation? Restoration,
    DateTimeOffset? FinalStartedAtUtc, WitnessedFinalSample[] FinalSamples)
{
    internal const string ProgressCode = "WVAC_WITNESSED_PROGRESS_V1";
}
internal sealed record WitnessedRecoveryState(WitnessedRecoveryPayload Payload,
    IReadOnlyDictionary<string, WitnessedStepEvidence> Evidence, WitnessedProgress Progress);

internal static class WitnessedRecoveryCodec
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase, PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true, MaxDepth = 24,
    };
    internal static byte[] Encode<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value, Options);
    internal static string Request<T>(T value)
    {
        byte[] bytes = Encode(value);
        try { return Convert.ToBase64String(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    internal static T Decode<T>(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length is < 1 or > 256 * 1024) throw new GateS2Exception("witnessed_payload_invalid");
        byte[] copy = bytes.ToArray();
        try
        {
            using var document = StrictJson.Parse(copy);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
                throw new GateS2Exception("witnessed_payload_invalid");
            RequireNoDuplicates(document.RootElement);
            if (document.RootElement.TryGetProperty("firstSound", out var result) &&
                result.ValueKind != JsonValueKind.Null)
                _ = StrictJson.RequireObject(result, "version", "verdict", "reason",
                    "failedStep", "exitCode", "publicResultJson");
            return JsonSerializer.Deserialize<T>(copy, Options)
                ?? throw new GateS2Exception("witnessed_payload_invalid");
        }
        catch (Exception e) when (e is JsonException or OperatorException)
        { throw new GateS2Exception("witnessed_payload_invalid"); }
        finally { CryptographicOperations.ZeroMemory(copy); }
    }
    private static void RequireNoDuplicates(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            HashSet<string> names = new(StringComparer.Ordinal);
            foreach (var property in value.EnumerateObject())
            {
                if (!names.Add(property.Name)) throw new GateS2Exception("witnessed_payload_invalid");
                RequireNoDuplicates(property.Value);
            }
        }
        else if (value.ValueKind == JsonValueKind.Array)
            foreach (var item in value.EnumerateArray()) RequireNoDuplicates(item);
    }
    internal static string Digest<T>(T value)
    {
        byte[] bytes = Encode(value);
        try { return RecoveryCard.Sha256Hex(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    internal static void RequireVolume(double volume)
    {
        if (!double.IsFinite(volume) || volume is < 0 or > 1)
            throw new GateS2Exception("witnessed_audio_invalid");
    }
    internal static void RequireFresh(DateTimeOffset time) => RequireFresh(time, DateTimeOffset.UtcNow);
    internal static void RequireFresh(DateTimeOffset time, DateTimeOffset now)
    {
        if (time.Offset != TimeSpan.Zero || time > now || time < now.AddMinutes(-2))
            throw new GateS2Exception("witnessed_sample_not_fresh");
    }
}
