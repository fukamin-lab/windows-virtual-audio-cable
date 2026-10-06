using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Wvac.FirstSoundGateS2;

internal sealed class PrivateArtifactSetV1
{
    internal const string ExpectedInfSha256 =
        "e5b5d5974a845c7bfb6dde036d2d48b79656e54d14b3e3cad26a909d80ef0b75";
    internal const string ExpectedCatSha256 =
        "d14457099d7aa1edab8c59bdb719ff51f528fe81e72d3efe721ab7a03cb2a07d";
    internal const string ExpectedSysSha256 =
        "26d969b2dbb8cadbe0c2f5e1343a6371d4d59e6a82eb9a60f4ca54c11b38f5fa";

    public required string InfSha256 { get; set; }
    public required string CatSha256 { get; set; }
    public required string SysSha256 { get; set; }

    internal void Validate()
    {
        RecoveryCard.RequireSha(InfSha256);
        RecoveryCard.RequireSha(CatSha256);
        RecoveryCard.RequireSha(SysSha256);
        if (InfSha256 != ExpectedInfSha256 || CatSha256 != ExpectedCatSha256 ||
            SysSha256 != ExpectedSysSha256)
        {
            throw new GateS2Exception("private_artifact_binding_invalid");
        }
    }
}

internal sealed class PrivateSecurityBaselineV1
{
    public required string BootIdentity { get; set; }
    public required string BitLockerVolumeIdentity { get; set; }
    public required string BitLockerProtection { get; set; }
    public bool SecureBoot { get; set; }
    public bool BcdTestSigning { get; set; }
    public bool BcdNoIntegrityChecks { get; set; }
    public bool HvciConfigured { get; set; }
    public bool HvciRunning { get; set; }

    internal void Validate()
    {
        PrivateRecoveryCodec.RequirePrivateString(BootIdentity, 256);
        PrivateRecoveryCodec.RequirePrivateString(BitLockerVolumeIdentity, 256);
        if (BitLockerProtection is not ("on" or "off"))
        {
            throw new GateS2Exception("private_security_baseline_invalid");
        }
    }
}

internal sealed class PrivateDefaultAudioRoleV1
{
    public required string Flow { get; set; }
    public required string Role { get; set; }
    public required string EndpointId { get; set; }

    internal string Validate()
    {
        if (Flow is not ("playback" or "recording") ||
            Role is not ("console" or "multimedia" or "communications"))
        {
            throw new GateS2Exception("private_audio_baseline_invalid");
        }
        PrivateRecoveryCodec.RequirePrivateString(EndpointId, 512);
        return $"{Flow}:{Role}";
    }
}

internal sealed class PrivateEndpointControlV1
{
    public required string EndpointId { get; set; }
    public double MasterVolumeScalar { get; set; }
    public bool Muted { get; set; }

    internal void Validate()
    {
        PrivateRecoveryCodec.RequirePrivateString(EndpointId, 512);
        if (!double.IsFinite(MasterVolumeScalar) || MasterVolumeScalar < 0 ||
            MasterVolumeScalar > 1)
        {
            throw new GateS2Exception("private_audio_baseline_invalid");
        }
    }
}

internal sealed class PrivateAudioBaselineV1
{
    public required List<PrivateDefaultAudioRoleV1> DefaultRoles { get; set; }
    public required List<PrivateEndpointControlV1> ActiveEndpoints { get; set; }

    internal void Validate()
    {
        string[] expectedRoles =
        [
            "playback:console", "playback:multimedia", "playback:communications",
            "recording:console", "recording:multimedia", "recording:communications",
        ];
        if (DefaultRoles.Count != expectedRoles.Length || ActiveEndpoints.Count is < 1 or > 512)
        {
            throw new GateS2Exception("private_audio_baseline_invalid");
        }
        HashSet<string> roles = new(StringComparer.Ordinal);
        foreach (PrivateDefaultAudioRoleV1 role in DefaultRoles)
        {
            if (!roles.Add(role.Validate()))
            {
                throw new GateS2Exception("private_audio_baseline_invalid");
            }
        }
        if (!roles.SetEquals(expectedRoles))
        {
            throw new GateS2Exception("private_audio_baseline_invalid");
        }
        HashSet<string> endpoints = new(StringComparer.Ordinal);
        foreach (PrivateEndpointControlV1 endpoint in ActiveEndpoints)
        {
            endpoint.Validate();
            if (!endpoints.Add(endpoint.EndpointId))
            {
                throw new GateS2Exception("private_audio_baseline_invalid");
            }
        }
        if (DefaultRoles.Any(role => !endpoints.Contains(role.EndpointId)))
        {
            throw new GateS2Exception("private_audio_baseline_invalid");
        }
    }
}

internal sealed class PrivatePlannedSelectorsV1
{
    public required string DeviceInstanceId { get; set; }
    public required string HardwareId { get; set; }
    public required string ServiceName { get; set; }
    public required string CertificateSubject { get; set; }
    public required string CertificateFriendlyName { get; set; }
    public required string CertificateKeyContainerName { get; set; }

    internal void Validate(string runId)
    {
        string compactUpper = runId.Replace("-", string.Empty, StringComparison.Ordinal)
            .ToUpperInvariant();
        string compactLower = runId.Replace("-", string.Empty, StringComparison.Ordinal);
        if (DeviceInstanceId != $"ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_{compactUpper}" ||
            HardwareId != "Root\\FukaminVirtualAudioCable" || ServiceName != "wvac" ||
            CertificateSubject != $"CN=WVAC Test {runId}" ||
            CertificateFriendlyName != $"WVAC Test {runId}" ||
            CertificateKeyContainerName != $"WVAC_Test_Key_{compactLower}")
        {
            throw new GateS2Exception("private_selector_binding_invalid");
        }
    }
}

internal sealed class PrivateRecoveryPayloadV1
{
    internal const string PayloadCode = "WVAC_FIRST_SOUND_PRIVATE_RECOVERY_V1";

    public required string Code { get; set; }
    public int Version { get; set; }
    public required string RunId { get; set; }
    public required string SourceCommit { get; set; }
    public required string SourceTree { get; set; }
    public required string ArtifactManifestSha256 { get; set; }
    public required string ApprovalDigest { get; set; }
    public required PrivateArtifactSetV1 Artifacts { get; set; }
    public required PrivateSecurityBaselineV1 SecurityBaseline { get; set; }
    public required PrivateAudioBaselineV1 AudioBaseline { get; set; }
    public required PrivatePlannedSelectorsV1 PlannedSelectors { get; set; }

    internal void Validate(string runId, string sourceCommit, string sourceTree,
        string artifactManifestSha256, string approvalDigest)
    {
        if (Code != PayloadCode || Version != 1 || RunId != runId ||
            SourceCommit != sourceCommit || SourceTree != sourceTree ||
            ArtifactManifestSha256 != artifactManifestSha256 ||
            ApprovalDigest != approvalDigest)
        {
            throw new GateS2Exception("private_payload_invalid");
        }
        Artifacts.Validate();
        SecurityBaseline.Validate();
        AudioBaseline.Validate();
        PlannedSelectors.Validate(runId);
    }
}

internal sealed class PrivateStepSelectorsV1
{
    public required string? CertificateThumbprint { get; set; }
    public required string? CertificatePublicDerSha256 { get; set; }
    public required string? DeviceInstanceId { get; set; }
    public required string? PublishedInf { get; set; }
    public required string? InstalledInfSha256 { get; set; }
    public required List<string>? TargetEndpointIds { get; set; }
    public required string? AudioEndpointId { get; set; }

    internal bool Any => CertificateThumbprint is not null || CertificatePublicDerSha256 is not null ||
                         DeviceInstanceId is not null || PublishedInf is not null ||
                         InstalledInfSha256 is not null || TargetEndpointIds is not null ||
                         AudioEndpointId is not null;
}

internal sealed class PrivateStepEvidenceV1
{
    internal const string EvidenceCode = "WVAC_FIRST_SOUND_PRIVATE_STEP_EVIDENCE_V1";

    public required string Code { get; set; }
    public int Version { get; set; }
    public required string RunId { get; set; }
    public required string SourceCommit { get; set; }
    public required string SourceTree { get; set; }
    public required string ArtifactManifestSha256 { get; set; }
    public required string ApprovalDigest { get; set; }
    public required string Operation { get; set; }
    public required string ReadbackSha256 { get; set; }
    public required PrivateStepSelectorsV1 Selectors { get; set; }
    // Optional for historical V1 evidence; required by the new connection and failed state.
    public PrivateFirstSoundResultV1? FirstSound { get; set; }
    public PrivateFirstSoundStopV1? FirstSoundStop { get; set; }

    internal void Validate(string expectedOperation, bool obligationCreated,
        bool outcomeUnknown, PrivateRecoveryPayloadV1 payload)
    {
        if (Code != EvidenceCode || Version != 1 || Operation != expectedOperation ||
            RunId != payload.RunId || SourceCommit != payload.SourceCommit ||
            SourceTree != payload.SourceTree ||
            ArtifactManifestSha256 != payload.ArtifactManifestSha256 ||
            ApprovalDigest != payload.ApprovalDigest)
        {
            throw new GateS2Exception("private_evidence_invalid");
        }
        RecoveryCard.RequireSha(ReadbackSha256);
        if (FirstSound is not null)
        {
            if (expectedOperation != "first_sound_test" || obligationCreated || outcomeUnknown)
                throw new GateS2Exception("private_evidence_invalid");
            FirstSound.Validate(ReadbackSha256);
        }
        if (FirstSoundStop is not null)
        {
            if (expectedOperation != "first_sound_test" || obligationCreated || outcomeUnknown ||
                FirstSound is not null || Selectors.Any)
                throw new GateS2Exception("private_evidence_invalid");
            FirstSoundStop.Validate(ReadbackSha256);
        }
        ValidateOptionalSelectors(payload);

        if (!SelectorsAllowedForOperation(expectedOperation))
        {
            throw new GateS2Exception("private_evidence_invalid");
        }
        if (outcomeUnknown) return;
        bool exact = expectedOperation switch
        {
            "certificate_create" => IsCertificateExact(),
            "driver_install" => IsDriverExact(),
            "wvac_audio_adjust" => IsAudioExact(),
            _ => !Selectors.Any,
        };
        if ((obligationCreated && !exact) || (!obligationCreated && Selectors.Any))
        {
            throw new GateS2Exception("private_evidence_invalid");
        }
    }

    private bool SelectorsAllowedForOperation(string operation) => operation switch
    {
        "certificate_create" => Selectors.DeviceInstanceId is null &&
                                Selectors.PublishedInf is null &&
                                Selectors.InstalledInfSha256 is null &&
                                Selectors.TargetEndpointIds is null &&
                                Selectors.AudioEndpointId is null,
        "driver_install" => Selectors.CertificateThumbprint is null &&
                            Selectors.CertificatePublicDerSha256 is null &&
                            Selectors.AudioEndpointId is null,
        "wvac_audio_adjust" => Selectors.CertificateThumbprint is null &&
                               Selectors.CertificatePublicDerSha256 is null &&
                               Selectors.DeviceInstanceId is null &&
                               Selectors.PublishedInf is null &&
                               Selectors.InstalledInfSha256 is null &&
                               Selectors.TargetEndpointIds is null,
        _ => !Selectors.Any,
    };

    private void ValidateOptionalSelectors(PrivateRecoveryPayloadV1 payload)
    {
        if (Selectors.CertificateThumbprint is not null &&
            !Regex.IsMatch(Selectors.CertificateThumbprint, "^[0-9A-F]{40}$",
                RegexOptions.CultureInvariant))
        {
            throw new GateS2Exception("private_evidence_invalid");
        }
        if (Selectors.CertificatePublicDerSha256 is not null)
        {
            RecoveryCard.RequireSha(Selectors.CertificatePublicDerSha256);
        }
        if (Selectors.DeviceInstanceId is not null &&
            Selectors.DeviceInstanceId != payload.PlannedSelectors.DeviceInstanceId)
        {
            throw new GateS2Exception("private_evidence_invalid");
        }
        if (Selectors.PublishedInf is not null &&
            !Regex.IsMatch(Selectors.PublishedInf, "^oem[0-9]{1,6}\\.inf$",
                RegexOptions.CultureInvariant))
        {
            throw new GateS2Exception("private_evidence_invalid");
        }
        if (Selectors.InstalledInfSha256 is not null)
        {
            RecoveryCard.RequireSha(Selectors.InstalledInfSha256);
        }
        if (Selectors.TargetEndpointIds is not null)
        {
            if (Selectors.TargetEndpointIds.Count != 4 ||
                Selectors.TargetEndpointIds.Any(value =>
                    string.IsNullOrWhiteSpace(value) || value.Length > 512) ||
                Selectors.TargetEndpointIds.Distinct(StringComparer.Ordinal).Count() != 4)
            {
                throw new GateS2Exception("private_evidence_invalid");
            }
        }
        if (Selectors.AudioEndpointId is not null)
        {
            PrivateRecoveryCodec.RequirePrivateString(Selectors.AudioEndpointId, 512);
        }
    }

    internal bool IsCertificateExact() => Selectors.CertificateThumbprint is not null &&
                                          Selectors.CertificatePublicDerSha256 is not null &&
                                          Selectors.DeviceInstanceId is null &&
                                          Selectors.PublishedInf is null &&
                                          Selectors.InstalledInfSha256 is null &&
                                          Selectors.TargetEndpointIds is null &&
                                          Selectors.AudioEndpointId is null;

    internal bool IsDriverExact() => Selectors.CertificateThumbprint is null &&
                                     Selectors.CertificatePublicDerSha256 is null &&
                                     Selectors.DeviceInstanceId is not null &&
                                     Selectors.PublishedInf is not null &&
                                     Selectors.InstalledInfSha256 is not null &&
                                     Selectors.TargetEndpointIds is { Count: 4 } &&
                                     Selectors.AudioEndpointId is null;

    internal bool IsAudioExact() => Selectors.CertificateThumbprint is null &&
                                    Selectors.CertificatePublicDerSha256 is null &&
                                    Selectors.DeviceInstanceId is null &&
                                    Selectors.PublishedInf is null &&
                                    Selectors.InstalledInfSha256 is null &&
                                    Selectors.TargetEndpointIds is null &&
                                    Selectors.AudioEndpointId is not null;
}

internal sealed record PrivateRecoveryStateV1(
    PrivateRecoveryPayloadV1 Payload,
    IReadOnlyDictionary<string, PrivateStepEvidenceV1> Evidence)
{
    internal object PublicReadiness(IReadOnlyList<string> unresolved)
    {
        bool certificateReady = SelectorReady("certificate_create", static value =>
            value.IsCertificateExact());
        bool driverReady = SelectorReady("driver_install", static value => value.IsDriverExact());
        bool audioReady = SelectorReady("wvac_audio_adjust", static value => value.IsAudioExact());
        bool requiredReady = unresolved.All(name => name switch
        {
            "security_prepare" => true,
            "certificate_create" => certificateReady,
            "driver_install" => driverReady,
            "wvac_audio_adjust" => audioReady,
            _ => true,
        });
        return new
        {
            privatePayloadVersion = 1,
            artifactHashCount = 3,
            securityBaselineReady = true,
            audioBaselineEndpointCount = Payload.AudioBaseline.ActiveEndpoints.Count,
            plannedCertificateSelectorReady = PlannedCertificateSelectorReady(),
            plannedDriverSelectorReady = PlannedDriverSelectorReady(),
            acquiredCertificateSelectorReady = certificateReady,
            acquiredDriverSelectorReady = driverReady,
            acquiredAudioSelectorReady = audioReady,
            requiredRollbackSelectorsReady = requiredReady,
            rawPrivateDataEmitted = false,
        };
    }

    private bool SelectorReady(string operation, Func<PrivateStepEvidenceV1, bool> predicate) =>
        Evidence.TryGetValue(operation, out PrivateStepEvidenceV1? value) && predicate(value);

    private bool PlannedCertificateSelectorReady() =>
        Payload.PlannedSelectors.CertificateSubject.Length > 0 &&
        Payload.PlannedSelectors.CertificateKeyContainerName.Length > 0;

    private bool PlannedDriverSelectorReady() =>
        Payload.PlannedSelectors.DeviceInstanceId.Length > 0 &&
        Payload.PlannedSelectors.HardwareId == "Root\\FukaminVirtualAudioCable" &&
        Payload.PlannedSelectors.ServiceName == "wvac";
}

internal static class PrivateRecoveryCodec
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 24,
        WriteIndented = false,
    };

    internal static PrivateRecoveryPayloadV1 DecodePayload(ReadOnlySpan<byte> bytes, string runId,
        string sourceCommit, string sourceTree, string artifactManifestSha256,
        string approvalDigest)
    {
        PrivateRecoveryPayloadV1 payload = Decode<PrivateRecoveryPayloadV1>(bytes);
        payload.Validate(runId, sourceCommit, sourceTree, artifactManifestSha256, approvalDigest);
        return payload;
    }

    internal static PrivateStepEvidenceV1 DecodeEvidence(ReadOnlySpan<byte> bytes,
        string operation, bool obligationCreated, bool outcomeUnknown,
        PrivateRecoveryPayloadV1 payload)
    {
        PrivateStepEvidenceV1 evidence = Decode<PrivateStepEvidenceV1>(bytes);
        evidence.Validate(operation, obligationCreated, outcomeUnknown, payload);
        return evidence;
    }

    internal static byte[] EncodeCanonical<T>(T value) =>
        JsonSerializer.SerializeToUtf8Bytes(value, Options);

    internal static string EncodeRequest<T>(T value)
    {
        byte[] bytes = EncodeCanonical(value);
        try { return Convert.ToBase64String(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal static void RequirePrivateString(string value, int maximum)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > maximum ||
            value.Any(char.IsControl))
        {
            throw new GateS2Exception("private_payload_invalid");
        }
    }

    private static T Decode<T>(ReadOnlySpan<byte> bytes)
    {
        byte[] copy = bytes.ToArray();
        try
        {
            using JsonDocument document = JsonDocument.Parse(copy, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 24,
            });
            RequireNoDuplicateProperties(document.RootElement);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new GateS2Exception("private_payload_invalid");
            }
            return JsonSerializer.Deserialize<T>(copy, Options)
                   ?? throw new GateS2Exception("private_payload_invalid");
        }
        catch (JsonException)
        {
            throw new GateS2Exception("private_payload_invalid");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    private static void RequireNoDuplicateProperties(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            HashSet<string> names = new(StringComparer.Ordinal);
            foreach (JsonProperty property in element.EnumerateObject())
            {
                if (!names.Add(property.Name))
                {
                    throw new GateS2Exception("private_payload_invalid");
                }
                RequireNoDuplicateProperties(property.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in element.EnumerateArray())
            {
                RequireNoDuplicateProperties(item);
            }
        }
    }
}
