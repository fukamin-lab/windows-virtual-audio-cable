using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using NAudio.CoreAudioApi;

namespace Wvac.LiveAudio;

internal sealed record EndpointAttestationSelector(
    string RunId,
    string DeviceInstanceId,
    string PublishedInf)
{
    public override string ToString() => nameof(EndpointAttestationSelector);
}

internal enum AttestationFailureReason
{
    None,
    SelectorMalformed,
    SelectorOversize,
    SelectorSchemaMismatch,
    SelectorRunIdInvalid,
    SelectorDeviceInstanceIdMismatch,
    SelectorPublishedInfInvalid,
    RootNotFound,
    RootQueryFailure,
    RootPropertyMissing,
    RootPropertyTypeMismatch,
    RootIdentityMismatch,
    RootStatusInvalid,
    RootContainerInvalid,
    TargetEndpointCountInvalid,
    TargetEndpointStateInvalid,
    EndpointPropertyMissing,
    EndpointPropertyTypeMismatch,
    ContainerBindingMismatch,
    DuplicateIdentity,
    TopologyContractMismatch,
    PolicyFormatVolumeMismatch,
    NotificationChurn,
    IdentityChanged,
    RuntimeQueryFailure
}

internal static class AttestationFailureReasonExtensions
{
    public static string ToWireValue(this AttestationFailureReason value) => value switch
    {
        AttestationFailureReason.None => "none",
        AttestationFailureReason.SelectorMalformed => "selector_malformed",
        AttestationFailureReason.SelectorOversize => "selector_oversize",
        AttestationFailureReason.SelectorSchemaMismatch => "selector_schema_mismatch",
        AttestationFailureReason.SelectorRunIdInvalid => "selector_run_id_invalid",
        AttestationFailureReason.SelectorDeviceInstanceIdMismatch =>
            "selector_device_instance_id_mismatch",
        AttestationFailureReason.SelectorPublishedInfInvalid => "selector_published_inf_invalid",
        AttestationFailureReason.RootNotFound => "root_not_found",
        AttestationFailureReason.RootQueryFailure => "root_query_failure",
        AttestationFailureReason.RootPropertyMissing => "root_property_missing",
        AttestationFailureReason.RootPropertyTypeMismatch => "root_property_type_mismatch",
        AttestationFailureReason.RootIdentityMismatch => "root_identity_mismatch",
        AttestationFailureReason.RootStatusInvalid => "root_status_invalid",
        AttestationFailureReason.RootContainerInvalid => "root_container_invalid",
        AttestationFailureReason.TargetEndpointCountInvalid => "target_endpoint_count_invalid",
        AttestationFailureReason.TargetEndpointStateInvalid => "target_endpoint_state_invalid",
        AttestationFailureReason.EndpointPropertyMissing => "endpoint_property_missing",
        AttestationFailureReason.EndpointPropertyTypeMismatch => "endpoint_property_type_mismatch",
        AttestationFailureReason.ContainerBindingMismatch => "container_binding_mismatch",
        AttestationFailureReason.DuplicateIdentity => "duplicate_identity",
        AttestationFailureReason.TopologyContractMismatch => "topology_contract_mismatch",
        AttestationFailureReason.PolicyFormatVolumeMismatch =>
            "policy_format_volume_mismatch",
        AttestationFailureReason.NotificationChurn => "notification_churn",
        AttestationFailureReason.IdentityChanged => "identity_changed",
        AttestationFailureReason.RuntimeQueryFailure => "runtime_query_failure",
        _ => "runtime_query_failure"
    };
}

internal static partial class EndpointAttestationSelectorCodec
{
    public const string Schema = "WVAC_ENDPOINT_ATTESTATION_SELECTOR_V1";
    public const int MaximumInputBytes = 2 * 1024;
    public const string TargetAbsentSmokeRunId = "12345678-1234-4abc-8def-1234567890ab";
    public const string TargetAbsentSmokePublishedInf = "oem42.inf";
    private const string DevicePrefix = "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_";

    [GeneratedRegex("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
        RegexOptions.CultureInvariant)]
    private static partial Regex RunIdPattern();

    [GeneratedRegex("^oem(?:0|[1-9][0-9]{0,9})\\.inf$", RegexOptions.CultureInvariant)]
    private static partial Regex PublishedInfPattern();

    public static string DeriveDeviceInstanceId(string runId) =>
        DevicePrefix + runId.Replace("-", string.Empty, StringComparison.Ordinal).ToUpperInvariant();

    public static EndpointAttestationSelector CreateTargetAbsentSmokeSelector() => new(
        TargetAbsentSmokeRunId,
        DeriveDeviceInstanceId(TargetAbsentSmokeRunId),
        TargetAbsentSmokePublishedInf);

    public static bool TryReadFromStandardInput(out EndpointAttestationSelector selector,
        out AttestationFailureReason failure)
    {
        var buffer = new byte[MaximumInputBytes + 1];
        try
        {
            var input = Console.OpenStandardInput();
            var length = 0;
            while (length < buffer.Length)
            {
                var read = input.Read(buffer, length, buffer.Length - length);
                if (read == 0) break;
                length += read;
            }
            if (length > MaximumInputBytes)
            {
                selector = default!;
                failure = AttestationFailureReason.SelectorOversize;
                return false;
            }
            return TryParse(buffer.AsMemory(0, length), out selector, out failure);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    public static bool TryParse(ReadOnlyMemory<byte> json,
        out EndpointAttestationSelector selector, out AttestationFailureReason failure)
    {
        selector = default!;
        if (json.Length > MaximumInputBytes)
        {
            failure = AttestationFailureReason.SelectorOversize;
            return false;
        }
        if (json.IsEmpty || json.Span.ContainsAnyExceptInRange((byte)0x00, (byte)0x7f))
        {
            failure = AttestationFailureReason.SelectorMalformed;
            return false;
        }

        try
        {
            using var document = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 3
            });
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                failure = AttestationFailureReason.SelectorSchemaMismatch;
                return false;
            }

            var values = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (property.Value.ValueKind != JsonValueKind.String ||
                    !values.TryAdd(property.Name, property.Value.GetString()!))
                {
                    failure = AttestationFailureReason.SelectorSchemaMismatch;
                    return false;
                }
            }

            if (values.Count != 4 ||
                !values.TryGetValue("schema", out var schema) ||
                !values.TryGetValue("runId", out var runId) ||
                !values.TryGetValue("deviceInstanceId", out var deviceInstanceId) ||
                !values.TryGetValue("publishedInf", out var publishedInf) ||
                !StringComparer.Ordinal.Equals(schema, Schema))
            {
                failure = AttestationFailureReason.SelectorSchemaMismatch;
                return false;
            }
            if (!RunIdPattern().IsMatch(runId) ||
                !Guid.TryParseExact(runId, "D", out var parsedRunId) ||
                !StringComparer.Ordinal.Equals(parsedRunId.ToString("D"), runId))
            {
                failure = AttestationFailureReason.SelectorRunIdInvalid;
                return false;
            }
            if (!StringComparer.Ordinal.Equals(deviceInstanceId, DeriveDeviceInstanceId(runId)))
            {
                failure = AttestationFailureReason.SelectorDeviceInstanceIdMismatch;
                return false;
            }
            if (!PublishedInfPattern().IsMatch(publishedInf))
            {
                failure = AttestationFailureReason.SelectorPublishedInfInvalid;
                return false;
            }

            selector = new EndpointAttestationSelector(runId, deviceInstanceId, publishedInf);
            failure = AttestationFailureReason.None;
            return true;
        }
        catch (JsonException)
        {
            failure = AttestationFailureReason.SelectorMalformed;
            return false;
        }
    }
}

internal sealed record StrictProperty<T>(bool Present, bool TypeExact, T Value)
{
    public static StrictProperty<T> Missing() => new(false, false, default!);
    public static StrictProperty<T> WrongType() => new(true, false, default!);
    public static StrictProperty<T> Exact(T value) => new(true, true, value);
}

internal sealed record RootAttestationSnapshot(
    string DeviceInstanceId,
    StrictProperty<IReadOnlyList<string>> HardwareIds,
    StrictProperty<string> MatchingDeviceId,
    StrictProperty<string> ClassName,
    StrictProperty<string> ServiceName,
    StrictProperty<string> ProviderName,
    StrictProperty<string> DriverInfPath,
    StrictProperty<Guid> ContainerId,
    uint Status,
    uint ProblemNumber)
{
    public override string ToString() => nameof(RootAttestationSnapshot);
}

internal sealed record EndpointAttestationSnapshot(
    string EndpointId,
    string FilterId,
    StrictProperty<Guid> EndpointContainerId,
    StrictProperty<string> FilterInstanceId,
    StrictProperty<Guid> FilterContainerId,
    StrictProperty<Guid> InterfaceClassGuid,
    StrictProperty<string> ReferenceString,
    DeviceState State,
    DataFlow Flow,
    uint ConnectorCount,
    bool ConnectorConnected,
    Guid ConnectorSubtype,
    StrictProperty<string> DeviceDescription,
    StrictProperty<string> InterfaceFriendlyName,
    string FriendlyName,
    StrictProperty<uint> NeverDefaultPolicy,
    StrictProperty<uint> EventDrivenPolicy,
    bool FormatSupported,
    bool VolumeReady)
{
    public override string ToString() => nameof(EndpointAttestationSnapshot);
}

internal sealed record EndpointRoleContract(
    EndpointRole Role,
    string ReferenceString,
    DataFlow Flow,
    Guid ConnectorSubtype,
    string FriendlyName,
    string InterfaceFriendlyName);

internal static class EndpointAttestationContract
{
    public const string EvidenceSchema = "WVAC_ENDPOINT_ATTESTATION_EVIDENCE_V1";
    public const string PublicSchema = "WVAC_ENDPOINT_ATTESTATION_V1";
    public const string HardwareId = "Root\\FukaminVirtualAudioCable";
    public const string ClassName = "MEDIA";
    public const string ServiceName = "wvac";
    public const string ProviderName = "Fukamin Lab";
    public const uint NeverDefaultPolicy = 0x00000307;
    public const uint EventDrivenPolicy = 1;
    public const uint DnStarted = 0x00000008;
    public const uint DnHasProblem = 0x00000400;

    public static readonly Guid KsCategoryAudio =
        new("6994AD04-93EF-11D0-A3CC-00A0C9223196");
    public static readonly Guid KsNodeTypeLineConnector =
        new("DFF21FE3-F70F-11D0-B917-00A0C9223196");
    public static readonly Guid KsNodeTypeMicrophone =
        new("DFF21BE1-F70F-11D0-B917-00A0C9223196");

    public static readonly IReadOnlyList<EndpointRoleContract> Roles =
    [
        new(EndpointRole.CableAPlayback, "TopologyCableAPlayback", DataFlow.Render,
            KsNodeTypeLineConnector,
            EndpointSet.DeviceDescriptionFor(EndpointRole.CableAPlayback),
            EndpointSet.InterfaceFriendlyNameFor(EndpointRole.CableAPlayback)),
        new(EndpointRole.CableARecording, "TopologyCableARecording", DataFlow.Capture,
            KsNodeTypeMicrophone,
            EndpointSet.DeviceDescriptionFor(EndpointRole.CableARecording),
            EndpointSet.InterfaceFriendlyNameFor(EndpointRole.CableARecording)),
        new(EndpointRole.CableBPlayback, "TopologyCableBPlayback", DataFlow.Render,
            KsNodeTypeLineConnector,
            EndpointSet.DeviceDescriptionFor(EndpointRole.CableBPlayback),
            EndpointSet.InterfaceFriendlyNameFor(EndpointRole.CableBPlayback)),
        new(EndpointRole.CableBRecording, "TopologyCableBRecording", DataFlow.Capture,
            KsNodeTypeMicrophone,
            EndpointSet.DeviceDescriptionFor(EndpointRole.CableBRecording),
            EndpointSet.InterfaceFriendlyNameFor(EndpointRole.CableBRecording))
    ];
}

internal sealed record EndpointAttestationEvaluation(
    bool Passed,
    AttestationFailureReason FailureReason,
    bool RootContractMatched,
    int TargetEndpointCount,
    int ActiveTargetEndpointCount,
    bool ContainerBindingMatched,
    bool RuntimeTopologyContractMatched,
    bool PolicyFormatVolumeMatched,
    IReadOnlyList<EndpointAttestationSnapshot> TargetEndpoints)
{
    public static EndpointAttestationEvaluation Fail(AttestationFailureReason reason,
        bool rootContractMatched = false, int targetEndpointCount = 0,
        int activeTargetEndpointCount = 0, bool containerBindingMatched = false,
        bool runtimeTopologyContractMatched = false,
        bool policyFormatVolumeMatched = false,
        IReadOnlyList<EndpointAttestationSnapshot>? targets = null) =>
        new(false, reason, rootContractMatched, targetEndpointCount,
            activeTargetEndpointCount, containerBindingMatched,
            runtimeTopologyContractMatched, policyFormatVolumeMatched,
            targets ?? Array.Empty<EndpointAttestationSnapshot>());
}

internal static class EndpointAttestationValidator
{
    public static EndpointAttestationEvaluation Validate(EndpointAttestationSelector selector,
        RootAttestationSnapshot root, IReadOnlyList<EndpointAttestationSnapshot> inventory)
    {
        var identity = EndpointOwnershipContractValidator.Validate(selector, root, inventory);
        if (!identity.Matched)
            return new EndpointAttestationEvaluation(false, identity.FailureReason,
                identity.RootContractMatched, identity.TargetEndpointCount,
                identity.ActiveTargetEndpointCount, identity.ContainerBindingMatched,
                identity.RuntimeTopologyContractMatched, false, identity.TargetEndpoints);
        if (identity.TargetEndpoints.Any(endpoint => !endpoint.VolumeReady))
            return EndpointAttestationEvaluation.Fail(
                AttestationFailureReason.PolicyFormatVolumeMismatch, true,
                identity.TargetEndpointCount, identity.ActiveTargetEndpointCount, true, true,
                targets: identity.TargetEndpoints);
        return new EndpointAttestationEvaluation(true, AttestationFailureReason.None, true,
            identity.TargetEndpointCount, identity.ActiveTargetEndpointCount, true, true, true,
            identity.TargetEndpoints);
    }
}

// Distinct ownership-purpose result. It cannot be returned as a V1 First Sound PASS.
internal sealed record EndpointOwnershipEvaluation(
    bool Matched, AttestationFailureReason FailureReason, bool RootContractMatched,
    int TargetEndpointCount, int ActiveTargetEndpointCount, bool ContainerBindingMatched,
    bool RuntimeTopologyContractMatched, bool PolicyFormatMatched,
    IReadOnlyList<EndpointAttestationSnapshot> TargetEndpoints)
{
    public static EndpointOwnershipEvaluation Fail(AttestationFailureReason reason,
        bool rootContractMatched = false, int targetEndpointCount = 0,
        int activeTargetEndpointCount = 0, bool containerBindingMatched = false,
        bool runtimeTopologyContractMatched = false, bool policyFormatMatched = false,
        IReadOnlyList<EndpointAttestationSnapshot>? targets = null) =>
        new(false, reason, rootContractMatched, targetEndpointCount, activeTargetEndpointCount,
            containerBindingMatched, runtimeTopologyContractMatched, policyFormatMatched,
            targets ?? Array.Empty<EndpointAttestationSnapshot>());
}

internal static class EndpointOwnershipContractValidator
{
    public static EndpointOwnershipEvaluation Validate(EndpointAttestationSelector selector,
        RootAttestationSnapshot root, IReadOnlyList<EndpointAttestationSnapshot> inventory)
    {
        var rootProperties = new object[]
        {
            root.HardwareIds, root.MatchingDeviceId, root.ClassName, root.ServiceName,
            root.ProviderName, root.DriverInfPath, root.ContainerId
        };
        if (rootProperties.Any(property => !GetPresent(property)))
        {
            return EndpointOwnershipEvaluation.Fail(AttestationFailureReason.RootPropertyMissing);
        }
        if (rootProperties.Any(property => !GetTypeExact(property)))
        {
            return EndpointOwnershipEvaluation.Fail(
                AttestationFailureReason.RootPropertyTypeMismatch);
        }
        if (!StringComparer.OrdinalIgnoreCase.Equals(root.DeviceInstanceId,
                selector.DeviceInstanceId) ||
            root.HardwareIds.Value.Count != 1 ||
            !StringComparer.OrdinalIgnoreCase.Equals(root.HardwareIds.Value[0],
                EndpointAttestationContract.HardwareId) ||
            !StringComparer.OrdinalIgnoreCase.Equals(root.MatchingDeviceId.Value,
                EndpointAttestationContract.HardwareId) ||
            !StringComparer.OrdinalIgnoreCase.Equals(root.ClassName.Value,
                EndpointAttestationContract.ClassName) ||
            !StringComparer.OrdinalIgnoreCase.Equals(root.ServiceName.Value,
                EndpointAttestationContract.ServiceName) ||
            !StringComparer.Ordinal.Equals(root.ProviderName.Value,
                EndpointAttestationContract.ProviderName) ||
            !StringComparer.OrdinalIgnoreCase.Equals(root.DriverInfPath.Value,
                selector.PublishedInf))
        {
            return EndpointOwnershipEvaluation.Fail(AttestationFailureReason.RootIdentityMismatch);
        }
        if ((root.Status & EndpointAttestationContract.DnStarted) == 0 ||
            (root.Status & EndpointAttestationContract.DnHasProblem) != 0 ||
            root.ProblemNumber != 0)
        {
            return EndpointOwnershipEvaluation.Fail(AttestationFailureReason.RootStatusInvalid);
        }
        if (root.ContainerId.Value == Guid.Empty)
        {
            return EndpointOwnershipEvaluation.Fail(AttestationFailureReason.RootContainerInvalid);
        }

        if (inventory.Any(endpoint => !endpoint.EndpointContainerId.Present))
        {
            return EndpointOwnershipEvaluation.Fail(
                AttestationFailureReason.EndpointPropertyMissing, true);
        }
        if (inventory.Any(endpoint => !endpoint.EndpointContainerId.TypeExact))
        {
            return EndpointOwnershipEvaluation.Fail(
                AttestationFailureReason.EndpointPropertyTypeMismatch, true);
        }

        var targets = inventory.Where(endpoint =>
                endpoint.EndpointContainerId.Present && endpoint.EndpointContainerId.TypeExact &&
                endpoint.EndpointContainerId.Value == root.ContainerId.Value)
            .ToArray();
        var activeCount = targets.Count(endpoint => endpoint.State == DeviceState.Active);
        if (targets.Length != EndpointAttestationContract.Roles.Count)
        {
            return EndpointOwnershipEvaluation.Fail(
                AttestationFailureReason.TargetEndpointCountInvalid, true,
                targets.Length, activeCount, targets: targets);
        }
        if (activeCount != targets.Length)
        {
            return EndpointOwnershipEvaluation.Fail(
                AttestationFailureReason.TargetEndpointStateInvalid, true,
                targets.Length, activeCount, targets: targets);
        }

        var endpointProperties = targets.SelectMany(endpoint => new object[]
        {
            endpoint.EndpointContainerId, endpoint.FilterInstanceId,
            endpoint.FilterContainerId, endpoint.InterfaceClassGuid,
            endpoint.ReferenceString, endpoint.NeverDefaultPolicy,
            endpoint.EventDrivenPolicy
        }).ToArray();
        if (endpointProperties.Any(property => !GetPresent(property)))
        {
            return EndpointOwnershipEvaluation.Fail(
                AttestationFailureReason.EndpointPropertyMissing, true,
                targets.Length, activeCount, targets: targets);
        }
        if (endpointProperties.Any(property => !GetTypeExact(property)))
        {
            return EndpointOwnershipEvaluation.Fail(
                AttestationFailureReason.EndpointPropertyTypeMismatch, true,
                targets.Length, activeCount, targets: targets);
        }

        var containerBinding = targets.All(endpoint =>
            endpoint.EndpointContainerId.Value == root.ContainerId.Value &&
            endpoint.FilterContainerId.Value == root.ContainerId.Value &&
            StringComparer.OrdinalIgnoreCase.Equals(endpoint.FilterInstanceId.Value,
                selector.DeviceInstanceId));
        if (!containerBinding)
        {
            return EndpointOwnershipEvaluation.Fail(
                AttestationFailureReason.ContainerBindingMismatch, true,
                targets.Length, activeCount, targets: targets);
        }

        if (!AllDistinct(targets.Select(endpoint => endpoint.EndpointId),
                StringComparer.OrdinalIgnoreCase) ||
            !AllDistinct(targets.Select(endpoint => endpoint.FilterId),
                StringComparer.OrdinalIgnoreCase) ||
            !AllDistinct(targets.Select(endpoint => endpoint.ReferenceString.Value),
                StringComparer.Ordinal))
        {
            return EndpointOwnershipEvaluation.Fail(AttestationFailureReason.DuplicateIdentity,
                true, targets.Length, activeCount, true, targets: targets);
        }

        var roles = EndpointAttestationContract.Roles.ToDictionary(
            role => role.ReferenceString, StringComparer.Ordinal);
        var topologyMatched = targets.All(endpoint =>
        {
            if (!roles.TryGetValue(endpoint.ReferenceString.Value, out var expected))
            {
                return false;
            }
            return endpoint.EndpointId.Length > 0 && endpoint.FilterId.Length > 0 &&
                endpoint.ConnectorCount == 1 && endpoint.ConnectorConnected &&
                endpoint.InterfaceClassGuid.Value == EndpointAttestationContract.KsCategoryAudio &&
                endpoint.Flow == expected.Flow &&
                endpoint.ConnectorSubtype == expected.ConnectorSubtype;
        }) && targets.Select(endpoint => endpoint.ReferenceString.Value)
            .Order(StringComparer.Ordinal).SequenceEqual(
                roles.Keys.Order(StringComparer.Ordinal), StringComparer.Ordinal);
        if (!topologyMatched)
        {
            return EndpointOwnershipEvaluation.Fail(
                AttestationFailureReason.TopologyContractMismatch, true,
                targets.Length, activeCount, true, targets: targets);
        }

        var readinessMatched = targets.All(endpoint =>
            endpoint.NeverDefaultPolicy.Value == EndpointAttestationContract.NeverDefaultPolicy &&
            endpoint.EventDrivenPolicy.Value == EndpointAttestationContract.EventDrivenPolicy &&
            endpoint.FormatSupported);
        if (!readinessMatched)
        {
            return EndpointOwnershipEvaluation.Fail(
                AttestationFailureReason.PolicyFormatVolumeMismatch, true,
                targets.Length, activeCount, true, true, targets: targets);
        }

        return new EndpointOwnershipEvaluation(true, AttestationFailureReason.None, true,
            targets.Length, activeCount, true, true, true, targets);
    }

    private static bool GetPresent(object property) => property switch
    {
        StrictProperty<IReadOnlyList<string>> value => value.Present,
        StrictProperty<string> value => value.Present,
        StrictProperty<Guid> value => value.Present,
        StrictProperty<uint> value => value.Present,
        _ => false
    };

    private static bool GetTypeExact(object property) => property switch
    {
        StrictProperty<IReadOnlyList<string>> value => value.TypeExact,
        StrictProperty<string> value => value.TypeExact,
        StrictProperty<Guid> value => value.TypeExact,
        StrictProperty<uint> value => value.TypeExact,
        _ => false
    };

    private static bool AllDistinct(IEnumerable<string> values, StringComparer comparer)
    {
        var set = new HashSet<string>(comparer);
        return values.All(value => value.Length > 0 && set.Add(value));
    }
}

internal enum EndpointAttestationEvidenceStage
{
    SelectorFailure,
    InitialCapture,
    Revalidation
}

internal static class EndpointAttestationEvidence
{
    public static string CreateHmac(EndpointAttestationSelector selector,
        RootAttestationSnapshot? root, EndpointAttestationEvaluation evaluation,
        ReadOnlySpan<byte> key, EndpointAttestationEvidenceStage stage,
        bool identityStable, AttestationFailureReason currentFailure,
        bool rootSnapshotsEqual, bool notificationEpochUnchanged)
    {
        var keyCopy = key.ToArray();
        try
        {
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, keyCopy);
            AppendString(hmac, "WVAC_ENDPOINT_ATTESTATION_ENVELOPE_V1");
            AppendInt32(hmac, (int)stage);
            AppendInt32(hmac, identityStable ? 1 : 0);
            AppendInt32(hmac, (int)currentFailure);
            AppendInt32(hmac, rootSnapshotsEqual ? 1 : 0);
            AppendInt32(hmac, notificationEpochUnchanged ? 1 : 0);
            AppendIdentity(hmac, selector, root, evaluation);
            var digest = hmac.GetHashAndReset();
            try
            {
                return Convert.ToHexString(digest);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(digest);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }
    }

    public static string CreateIdentityHmac(EndpointAttestationSelector selector,
        RootAttestationSnapshot? root, EndpointAttestationEvaluation evaluation,
        ReadOnlySpan<byte> key)
    {
        var keyCopy = key.ToArray();
        try
        {
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, keyCopy);
            AppendIdentity(hmac, selector, root, evaluation);
            var digest = hmac.GetHashAndReset();
            try
            {
                return Convert.ToHexString(digest);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(digest);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }
    }

    private static void AppendIdentity(IncrementalHash hmac,
        EndpointAttestationSelector selector, RootAttestationSnapshot? root,
        EndpointAttestationEvaluation evaluation)
    {
        AppendString(hmac, EndpointAttestationContract.EvidenceSchema);
        AppendString(hmac, selector.RunId);
        AppendCanonicalWindowsId(hmac, selector.DeviceInstanceId);
        AppendCanonicalWindowsId(hmac, selector.PublishedInf);
        AppendInt32(hmac, evaluation.Passed ? 1 : 0);
        AppendInt32(hmac, (int)evaluation.FailureReason);
        AppendInt32(hmac, evaluation.TargetEndpointCount);
        AppendInt32(hmac, evaluation.ActiveTargetEndpointCount);
        if (root is null)
        {
            AppendInt32(hmac, 0);
        }
        else
        {
            AppendInt32(hmac, 1);
            AppendCanonicalWindowsId(hmac, root.DeviceInstanceId);
            AppendStrings(hmac, root.HardwareIds, canonicalWindowsIds: true);
            AppendProperty(hmac, root.MatchingDeviceId, canonicalWindowsId: true);
            AppendProperty(hmac, root.ClassName, canonicalWindowsId: true);
            AppendProperty(hmac, root.ServiceName, canonicalWindowsId: true);
            AppendProperty(hmac, root.ProviderName);
            AppendProperty(hmac, root.DriverInfPath, canonicalWindowsId: true);
            AppendProperty(hmac, root.ContainerId);
            AppendUInt32(hmac, root.Status);
            AppendUInt32(hmac, root.ProblemNumber);
        }
        foreach (var endpoint in evaluation.TargetEndpoints
                     .OrderBy(item => RoleOrder(item.ReferenceString), Comparer<int>.Default)
                     .ThenBy(item => item.ReferenceString.Value, StringComparer.Ordinal)
                     .ThenBy(item => item.EndpointId, StringComparer.Ordinal))
        {
            AppendCanonicalWindowsId(hmac, endpoint.EndpointId);
            AppendCanonicalWindowsId(hmac, endpoint.FilterId);
            AppendProperty(hmac, endpoint.EndpointContainerId);
            AppendProperty(hmac, endpoint.FilterInstanceId, canonicalWindowsId: true);
            AppendProperty(hmac, endpoint.FilterContainerId);
            AppendProperty(hmac, endpoint.InterfaceClassGuid);
            AppendProperty(hmac, endpoint.ReferenceString);
            AppendInt32(hmac, (int)endpoint.State);
            AppendInt32(hmac, (int)endpoint.Flow);
            AppendUInt32(hmac, endpoint.ConnectorCount);
            AppendInt32(hmac, endpoint.ConnectorConnected ? 1 : 0);
            AppendGuid(hmac, endpoint.ConnectorSubtype);
            // FriendlyName is localized/composited UI text. It is retained only
            // in the private snapshot for diagnostics and is deliberately absent
            // from the authoritative stable-identity HMAC.
            AppendProperty(hmac, endpoint.NeverDefaultPolicy);
            AppendProperty(hmac, endpoint.EventDrivenPolicy);
            AppendInt32(hmac, endpoint.FormatSupported ? 1 : 0);
            AppendInt32(hmac, endpoint.VolumeReady ? 1 : 0);
        }
    }

    public static object CreatePublicDetails(EndpointAttestationEvaluation evaluation,
        bool identityStable, AttestationFailureReason currentFailure, string evidenceHmac) => new
    {
        schema = EndpointAttestationContract.PublicSchema,
        attested = evaluation.Passed && identityStable &&
            currentFailure == AttestationFailureReason.None,
        root_contract_matched = evaluation.RootContractMatched,
        target_endpoint_count = evaluation.TargetEndpointCount,
        active_target_endpoint_count = evaluation.ActiveTargetEndpointCount,
        container_binding_matched = evaluation.ContainerBindingMatched,
        runtime_topology_contract_matched = evaluation.RuntimeTopologyContractMatched,
        policy_format_volume_matched = evaluation.PolicyFormatVolumeMatched,
        identity_stable = identityStable,
        evidence_hmac_sha256 = evidenceHmac,
        failure_reason = currentFailure.ToWireValue()
    };

    public static string CreateFailureHmac(AttestationFailureReason failure,
        ReadOnlySpan<byte> key)
    {
        var selector = new EndpointAttestationSelector(string.Empty, string.Empty, string.Empty);
        var evaluation = EndpointAttestationEvaluation.Fail(failure);
        return CreateHmac(selector, null, evaluation, key,
            EndpointAttestationEvidenceStage.SelectorFailure, false, failure, false, false);
    }

    private static void AppendStrings(IncrementalHash hash,
        StrictProperty<IReadOnlyList<string>> property, bool canonicalWindowsIds = false)
    {
        AppendInt32(hash, property.Present ? 1 : 0);
        AppendInt32(hash, property.TypeExact ? 1 : 0);
        AppendInt32(hash, property.TypeExact ? property.Value.Count : 0);
        if (property.TypeExact)
        {
            foreach (var value in property.Value)
            {
                if (canonicalWindowsIds) AppendCanonicalWindowsId(hash, value);
                else AppendString(hash, value);
            }
        }
    }

    private static void AppendProperty(IncrementalHash hash, StrictProperty<string> property,
        bool canonicalWindowsId = false)
    {
        AppendInt32(hash, property.Present ? 1 : 0);
        AppendInt32(hash, property.TypeExact ? 1 : 0);
        if (property.TypeExact)
        {
            if (canonicalWindowsId) AppendCanonicalWindowsId(hash, property.Value);
            else AppendString(hash, property.Value);
        }
    }

    private static void AppendProperty(IncrementalHash hash, StrictProperty<Guid> property)
    {
        AppendInt32(hash, property.Present ? 1 : 0);
        AppendInt32(hash, property.TypeExact ? 1 : 0);
        if (property.TypeExact) AppendGuid(hash, property.Value);
    }

    private static void AppendProperty(IncrementalHash hash, StrictProperty<uint> property)
    {
        AppendInt32(hash, property.Present ? 1 : 0);
        AppendInt32(hash, property.TypeExact ? 1 : 0);
        if (property.TypeExact) AppendUInt32(hash, property.Value);
    }

    private static void AppendString(IncrementalHash hash, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        try
        {
            AppendInt32(hash, bytes.Length);
            hash.AppendData(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static void AppendCanonicalWindowsId(IncrementalHash hash, string value) =>
        AppendString(hash, value.ToUpperInvariant());

    private static int RoleOrder(StrictProperty<string> referenceString)
    {
        if (!referenceString.TypeExact) return int.MaxValue;
        for (var index = 0; index < EndpointAttestationContract.Roles.Count; index++)
        {
            if (StringComparer.Ordinal.Equals(
                    EndpointAttestationContract.Roles[index].ReferenceString,
                    referenceString.Value)) return index;
        }
        return int.MaxValue;
    }

    private static void AppendGuid(IncrementalHash hash, Guid value)
    {
        Span<byte> bytes = stackalloc byte[16];
        value.TryWriteBytes(bytes);
        hash.AppendData(bytes);
        CryptographicOperations.ZeroMemory(bytes);
    }

    private static void AppendInt32(IncrementalHash hash, int value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, value);
        hash.AppendData(bytes);
    }

    private static void AppendUInt32(IncrementalHash hash, uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);
        hash.AppendData(bytes);
    }
}

internal sealed record EndpointAttestationSelfTestResult(bool Passed, object PublicDetails);

internal static class EndpointAttestationSelfTests
{
    public static EndpointAttestationSelfTestResult Run()
    {
        const string runId = EndpointAttestationSelectorCodec.TargetAbsentSmokeRunId;
        var selectorJson = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            schema = EndpointAttestationSelectorCodec.Schema,
            runId,
            deviceInstanceId = EndpointAttestationSelectorCodec.DeriveDeviceInstanceId(runId),
            publishedInf = EndpointAttestationSelectorCodec.TargetAbsentSmokePublishedInf
        }));
        var selectorValid = EndpointAttestationSelectorCodec.TryParse(selectorJson,
            out var selector, out _);
        var malformedRejected = !EndpointAttestationSelectorCodec.TryParse("{"u8.ToArray(),
            out _, out var malformedReason) &&
            malformedReason == AttestationFailureReason.SelectorMalformed;
        var oversizedRejected = !EndpointAttestationSelectorCodec.TryParse(
            new byte[EndpointAttestationSelectorCodec.MaximumInputBytes + 1], out _,
            out var oversizedReason) && oversizedReason == AttestationFailureReason.SelectorOversize;
        var derivedMismatch = MutateSelector(selectorJson, "deviceInstanceId", "ROOT\\INVALID");
        var derivedMismatchRejected = !EndpointAttestationSelectorCodec.TryParse(derivedMismatch,
            out _, out var derivedReason) &&
            derivedReason == AttestationFailureReason.SelectorDeviceInstanceIdMismatch;
        var oemMismatch = MutateSelector(selectorJson, "publishedInf", "OEM0042.inf");
        var oemMismatchRejected = !EndpointAttestationSelectorCodec.TryParse(oemMismatch,
            out _, out var oemReason) &&
            oemReason == AttestationFailureReason.SelectorPublishedInfInvalid;

        var container = new Guid("11111111-2222-4333-8444-555555555555");
        var root = GoodRoot(selector, container);
        var endpoints = GoodEndpoints(selector, container);
        var baseline = EndpointAttestationValidator.Validate(selector, root, endpoints);
        var rootWrongHardwareId = Rejects(selector,
            root with { HardwareIds = StrictProperty<IReadOnlyList<string>>.Exact(["Root\\Other"]) },
            endpoints, AttestationFailureReason.RootIdentityMismatch);
        var rootWrongType = Rejects(selector,
            root with { ProviderName = StrictProperty<string>.WrongType() }, endpoints,
            AttestationFailureReason.RootPropertyTypeMismatch);
        var rootNotStarted = Rejects(selector,
            root with { Status = 0 }, endpoints, AttestationFailureReason.RootStatusInvalid);
        var rootProblem = Rejects(selector,
            root with { ProblemNumber = 10 }, endpoints, AttestationFailureReason.RootStatusInvalid);
        var rootWrongProvider = Rejects(selector,
            root with { ProviderName = StrictProperty<string>.Exact("Other") }, endpoints,
            AttestationFailureReason.RootIdentityMismatch);
        var rootWrongService = Rejects(selector,
            root with { ServiceName = StrictProperty<string>.Exact("other") }, endpoints,
            AttestationFailureReason.RootIdentityMismatch);
        var rootWrongInf = Rejects(selector,
            root with { DriverInfPath = StrictProperty<string>.Exact("oem43.inf") }, endpoints,
            AttestationFailureReason.RootIdentityMismatch);
        var rootEmptyContainer = Rejects(selector,
            root with { ContainerId = StrictProperty<Guid>.Exact(Guid.Empty) }, endpoints,
            AttestationFailureReason.RootContainerInvalid);
        var threeEndpoints = Rejects(selector, root, endpoints[..3],
            AttestationFailureReason.TargetEndpointCountInvalid);
        var fiveEndpoints = Rejects(selector, root,
            [.. endpoints, endpoints[0] with { EndpointId = "endpoint-5", FilterId = "filter-5" }],
            AttestationFailureReason.TargetEndpointCountInvalid);
        var nonActive = (EndpointAttestationSnapshot[])endpoints.Clone();
        nonActive[0] = nonActive[0] with { State = DeviceState.Disabled };
        var nonActiveRejected = Rejects(selector, root, nonActive,
            AttestationFailureReason.TargetEndpointStateInvalid);
        var decoy = endpoints[0] with
        {
            EndpointId = "ordinary-endpoint",
            FilterId = "ordinary-filter",
            EndpointContainerId = StrictProperty<Guid>.Exact(
                new Guid("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")),
            FriendlyName = endpoints[0].FriendlyName
        };
        var decoyIgnored = EndpointAttestationValidator.Validate(selector, root,
            [decoy, .. endpoints]).Passed;
        var nameOnlyImpostors = endpoints.Select((endpoint, index) => endpoint with
        {
            EndpointId = $"impostor-endpoint-{index}",
            FilterId = $"impostor-filter-{index}",
            EndpointContainerId = StrictProperty<Guid>.Exact(
                new Guid("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")),
            FilterContainerId = StrictProperty<Guid>.Exact(
                new Guid("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")),
        }).ToArray();
        var nameOnlyImpostorsRejected = Rejects(selector, root, nameOnlyImpostors,
            AttestationFailureReason.TargetEndpointCountInvalid);
        var compositeNames = endpoints.Select((endpoint, index) => endpoint with
        {
            FriendlyName = $"{index + 2} - {endpoint.FriendlyName}"
        }).ToArray();
        var compositeNamesAccepted =
            EndpointAttestationValidator.Validate(selector, root, compositeNames).Passed;
        var localizedNames = endpoints.Select((endpoint, index) => endpoint with
        {
            FriendlyName = $"ローカライズ済みエンドポイント {index + 1}"
        }).ToArray();
        var localizedNamesAccepted =
            EndpointAttestationValidator.Validate(selector, root, localizedNames).Passed;
        var unreadableContainer = decoy with
        {
            EndpointContainerId = StrictProperty<Guid>.Missing()
        };
        var unreadableContainerRejected = Rejects(selector, root,
            [unreadableContainer, .. endpoints], AttestationFailureReason.EndpointPropertyMissing);
        var duplicateEndpoint = MutateEndpoint(endpoints, 1,
            endpoint => endpoint with { EndpointId = endpoints[0].EndpointId });
        var duplicateEndpointRejected = Rejects(selector, root, duplicateEndpoint,
            AttestationFailureReason.DuplicateIdentity);
        var duplicateFilter = MutateEndpoint(endpoints, 1,
            endpoint => endpoint with { FilterId = endpoints[0].FilterId });
        var duplicateFilterRejected = Rejects(selector, root, duplicateFilter,
            AttestationFailureReason.DuplicateIdentity);
        var duplicateReference = MutateEndpoint(endpoints, 1,
            endpoint => endpoint with { ReferenceString = endpoints[0].ReferenceString });
        var duplicateReferenceRejected = Rejects(selector, root, duplicateReference,
            AttestationFailureReason.DuplicateIdentity);
        var badTopology = MutateEndpoint(endpoints, 0,
            endpoint => endpoint with { ConnectorCount = 2 });
        var badTopologyRejected = Rejects(selector, root, badTopology,
            AttestationFailureReason.TopologyContractMismatch);
        var badSubtype = MutateEndpoint(endpoints, 0,
            endpoint => endpoint with { ConnectorSubtype = Guid.Empty });
        var badSubtypeRejected = Rejects(selector, root, badSubtype,
            AttestationFailureReason.TopologyContractMismatch);
        var badPolicy = MutateEndpoint(endpoints, 0,
            endpoint => endpoint with
            {
                NeverDefaultPolicy = StrictProperty<uint>.Exact(0)
            });
        var badPolicyRejected = Rejects(selector, root, badPolicy,
            AttestationFailureReason.PolicyFormatVolumeMismatch);
        var badFormat = MutateEndpoint(endpoints, 0,
            endpoint => endpoint with { FormatSupported = false });
        var badFormatRejected = Rejects(selector, root, badFormat,
            AttestationFailureReason.PolicyFormatVolumeMismatch);

        var key = Enumerable.Repeat((byte)0x5a, 32).ToArray();
        var hmacA = EndpointAttestationEvidence.CreateHmac(selector, root, baseline, key,
            EndpointAttestationEvidenceStage.InitialCapture, true,
            AttestationFailureReason.None, true, true);
        var hmacB = EndpointAttestationEvidence.CreateHmac(selector, root, baseline, key,
            EndpointAttestationEvidenceStage.InitialCapture, true,
            AttestationFailureReason.None, true, true);
        var churnedEndpoints = MutateEndpoint(endpoints, 0,
            endpoint => endpoint with { FilterId = "filter-churned" });
        var churned = EndpointAttestationValidator.Validate(selector, root, churnedEndpoints);
        var initialIdentityHmac = EndpointAttestationEvidence.CreateIdentityHmac(
            selector, root, baseline, key);
        var churnedIdentityHmac = EndpointAttestationEvidence.CreateIdentityHmac(
            selector, root, churned, key);
        var stableRevalidationEnvelope = EndpointAttestationEvidence.CreateHmac(selector, root,
            baseline, key, EndpointAttestationEvidenceStage.Revalidation, true,
            AttestationFailureReason.None, true, true);
        var identityFailureEnvelope = EndpointAttestationEvidence.CreateHmac(selector, root,
            baseline, key, EndpointAttestationEvidenceStage.Revalidation, false,
            AttestationFailureReason.IdentityChanged, true, true);
        var hmacDeterministic = StringComparer.Ordinal.Equals(hmacA, hmacB);
        var churnDetected = !StringComparer.Ordinal.Equals(
            initialIdentityHmac, churnedIdentityHmac);
        var localizedEvaluation = EndpointAttestationValidator.Validate(
            selector, root, localizedNames);
        var localizedIdentityHmac = EndpointAttestationEvidence.CreateIdentityHmac(
            selector, root, localizedEvaluation, key);
        var friendlyNameIsDiagnosticOnly = StringComparer.Ordinal.Equals(
            initialIdentityHmac, localizedIdentityHmac);
        var identityFailureEnvelopeBound = !StringComparer.Ordinal.Equals(
            stableRevalidationEnvelope, identityFailureEnvelope);
        var rawDeviceToken = selector.DeviceInstanceId.Replace("\\", string.Empty,
            StringComparison.Ordinal);
        var hmacPrivacy = hmacA.Length == 64 &&
            !hmacA.Contains(runId.Replace("-", string.Empty, StringComparison.Ordinal),
                StringComparison.OrdinalIgnoreCase) &&
            !hmacA.Contains(rawDeviceToken, StringComparison.OrdinalIgnoreCase);
        CryptographicOperations.ZeroMemory(key);
        CryptographicOperations.ZeroMemory(selectorJson);
        CryptographicOperations.ZeroMemory(derivedMismatch);
        CryptographicOperations.ZeroMemory(oemMismatch);

        var checks = new Dictionary<string, bool>(StringComparer.Ordinal)
        {
            ["selector_valid"] = selectorValid,
            ["selector_malformed_rejected"] = malformedRejected,
            ["selector_oversize_rejected"] = oversizedRejected,
            ["selector_derived_mismatch_rejected"] = derivedMismatchRejected,
            ["selector_oem_mismatch_rejected"] = oemMismatchRejected,
            ["baseline_four_active_pass"] = baseline.Passed,
            ["root_wrong_hardware_id_rejected"] = rootWrongHardwareId,
            ["root_wrong_type_rejected"] = rootWrongType,
            ["root_not_started_rejected"] = rootNotStarted,
            ["root_problem_rejected"] = rootProblem,
            ["root_wrong_provider_rejected"] = rootWrongProvider,
            ["root_wrong_service_rejected"] = rootWrongService,
            ["root_wrong_inf_rejected"] = rootWrongInf,
            ["root_empty_container_rejected"] = rootEmptyContainer,
            ["three_endpoints_rejected"] = threeEndpoints,
            ["five_endpoints_rejected"] = fiveEndpoints,
            ["nonactive_target_rejected"] = nonActiveRejected,
            ["same_name_decoy_other_container_ignored"] = decoyIgnored,
            ["name_only_impostors_rejected"] = nameOnlyImpostorsRejected,
            ["composite_friendly_names_accepted"] = compositeNamesAccepted,
            ["localized_friendly_names_accepted"] = localizedNamesAccepted,
            ["friendly_name_excluded_from_identity_hmac"] = friendlyNameIsDiagnosticOnly,
            ["unreadable_endpoint_container_rejected"] = unreadableContainerRejected,
            ["duplicate_endpoint_rejected"] = duplicateEndpointRejected,
            ["duplicate_filter_rejected"] = duplicateFilterRejected,
            ["duplicate_reference_rejected"] = duplicateReferenceRejected,
            ["bad_topology_rejected"] = badTopologyRejected,
            ["bad_subtype_rejected"] = badSubtypeRejected,
            ["bad_policy_rejected"] = badPolicyRejected,
            ["bad_format_rejected"] = badFormatRejected,
            ["churn_identity_digest_changed"] = churnDetected,
            ["identity_failure_envelope_bound"] = identityFailureEnvelopeBound,
            ["hmac_deterministic"] = hmacDeterministic,
            ["hmac_privacy"] = hmacPrivacy
        };
        return new EndpointAttestationSelfTestResult(checks.Values.All(value => value), checks);
    }

    internal static RootAttestationSnapshot GoodRoot(EndpointAttestationSelector selector,
        Guid container) => new(selector.DeviceInstanceId,
        StrictProperty<IReadOnlyList<string>>.Exact([EndpointAttestationContract.HardwareId]),
        StrictProperty<string>.Exact(EndpointAttestationContract.HardwareId),
        StrictProperty<string>.Exact(EndpointAttestationContract.ClassName),
        StrictProperty<string>.Exact(EndpointAttestationContract.ServiceName),
        StrictProperty<string>.Exact(EndpointAttestationContract.ProviderName),
        StrictProperty<string>.Exact(selector.PublishedInf),
        StrictProperty<Guid>.Exact(container), EndpointAttestationContract.DnStarted, 0);

    internal static EndpointAttestationSnapshot[] GoodEndpoints(
        EndpointAttestationSelector selector, Guid container) =>
        EndpointAttestationContract.Roles.Select((role, index) => new EndpointAttestationSnapshot(
            $"endpoint-{index}", $"filter-{index}", StrictProperty<Guid>.Exact(container),
            StrictProperty<string>.Exact(selector.DeviceInstanceId),
            StrictProperty<Guid>.Exact(container),
            StrictProperty<Guid>.Exact(EndpointAttestationContract.KsCategoryAudio),
            StrictProperty<string>.Exact(role.ReferenceString), DeviceState.Active, role.Flow, 1,
            true, role.ConnectorSubtype,
            StrictProperty<string>.Exact(role.FriendlyName),
            StrictProperty<string>.Exact(role.InterfaceFriendlyName), role.FriendlyName,
            StrictProperty<uint>.Exact(EndpointAttestationContract.NeverDefaultPolicy),
            StrictProperty<uint>.Exact(EndpointAttestationContract.EventDrivenPolicy), true, true))
            .ToArray();

    private static EndpointAttestationSnapshot[] MutateEndpoint(
        EndpointAttestationSnapshot[] endpoints, int index,
        Func<EndpointAttestationSnapshot, EndpointAttestationSnapshot> mutation)
    {
        var copy = (EndpointAttestationSnapshot[])endpoints.Clone();
        copy[index] = mutation(copy[index]);
        return copy;
    }

    private static bool Rejects(EndpointAttestationSelector selector,
        RootAttestationSnapshot root, IReadOnlyList<EndpointAttestationSnapshot> endpoints,
        AttestationFailureReason reason)
    {
        var result = EndpointAttestationValidator.Validate(selector, root, endpoints);
        return !result.Passed && result.FailureReason == reason;
    }

    private static byte[] MutateSelector(byte[] source, string property, string value)
    {
        using var document = JsonDocument.Parse(source);
        var values = document.RootElement.EnumerateObject()
            .ToDictionary(item => item.Name, item => item.Value.GetString()!, StringComparer.Ordinal);
        values[property] = value;
        return JsonSerializer.SerializeToUtf8Bytes(values);
    }
}
