using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Wvac.FirstSoundGateS2;

internal static class FirstSoundOwnerApprovalProductionV1
{
    internal const bool IsReady = false;
    internal const string UnavailableReason =
        "human_verified_signer_authoritative_binding_protected_trust_and_replay_root_not_wired";
}

// Everything below this marker is an executable synthetic specification for A1.
// Its caller-supplied key and temp root are deliberately not production authority.

internal sealed record FirstSoundSourcePinsV1(
    string S2SourceCommit,
    string S2SourceTree,
    string S1SourceCommit,
    string S1SourceTree,
    string S0SourceCommit,
    string S0SourceTree);

internal sealed record FirstSoundArtifactPinsV1(
    string ManifestSha256,
    string InfSha256,
    string CatSha256,
    string SysSha256);

internal sealed record FirstSoundApprovalOperationV1(
    string Name,
    string Target,
    string InverseIntent);

internal sealed class FirstSoundApprovalPacketV1
{
    internal const string PacketCode = "WVAC_FIRST_SOUND_OWNER_APPROVAL_PACKET_V1";
    internal const string VerificationMethod = "windows_hello_keycredential_v1";
    internal const string RunIdPolicy = "generate_during_claim_release_after_durable_readback";
    internal const string RecoveryAccessStatement =
        "owner_confirms_usable_bitlocker_recovery_material_is_accessible_now";

    private static readonly IReadOnlyList<FirstSoundApprovalOperationV1> FixedOperations =
        Array.AsReadOnly<FirstSoundApprovalOperationV1>(
    [
        new("security_prepare", "approved_machine_fixed_security_baseline",
            "restore_security_baseline"),
        new("reboot_after_security_prepare", "approved_machine_boot_state",
            "reconcile_boot_security_state"),
        new("certificate_create", "post_approval_run_owned_certificate_and_private_key",
            "remove_run_owned_certificate_and_private_key"),
        new("driver_install", "s0_manifest_bound_wvac_package_and_root_device",
            "remove_exact_wvac_device_package_and_service"),
        new("wvac_audio_adjust", "strong_identity_bound_wvac_endpoints_only",
            "restore_exact_wvac_endpoint_volume_and_mute"),
        new("first_sound_test", "shared_a_b_simultaneous_and_five_minute_trials",
            "stop_bounded_audio_and_preserve_evidence"),
        new("wvac_audio_restore", "strong_identity_bound_wvac_endpoints_only",
            "reconcile_target_audio_restoration"),
        new("driver_uninstall", "s0_manifest_bound_wvac_package_and_root_device",
            "reconcile_exact_driver_absence"),
        new("certificate_cleanup", "post_approval_run_owned_certificate_and_private_key",
            "reconcile_run_certificate_absence"),
        new("security_restore", "approved_machine_fixed_security_baseline",
            "reconcile_security_baseline"),
        new("reboot_after_security_restore", "approved_machine_boot_state",
            "reconcile_restored_boot_security_state"),
        new("final_restoration", "approved_machine_security_and_ordinary_audio_baseline",
            "preserve_card_until_two_stable_samples"),
    ]);

    [JsonPropertyOrder(0)]
    public string Code { get; init; } = PacketCode;
    [JsonPropertyOrder(1)]
    public int Version { get; init; } = 1;
    [JsonPropertyOrder(2)]
    public required string ApprovalRequestId { get; init; }
    [JsonPropertyOrder(3)]
    public required FirstSoundSourcePinsV1 Source { get; init; }
    [JsonPropertyOrder(4)]
    public required FirstSoundArtifactPinsV1 Artifacts { get; init; }
    [JsonPropertyOrder(5)]
    public required string FreshPreflightPairSha256 { get; init; }
    [JsonPropertyOrder(6)]
    public string OwnerRecoveryAccess { get; init; } = RecoveryAccessStatement;
    [JsonPropertyOrder(7)]
    public string OwnerVerificationMethod { get; init; } = VerificationMethod;
    [JsonPropertyOrder(8)]
    public string RunIdCreation { get; init; } = RunIdPolicy;
    [JsonPropertyOrder(9)]
    public int MaxRuns { get; init; } = 1;
    [JsonPropertyOrder(10)]
    public IReadOnlyList<FirstSoundApprovalOperationV1> Operations { get; init; } =
        FixedOperations;

    internal static FirstSoundApprovalPacketV1 Create(
        string approvalRequestId,
        FirstSoundSourcePinsV1 source,
        FirstSoundArtifactPinsV1 artifacts,
        string freshPreflightPairSha256)
    {
        FirstSoundApprovalPacketV1 packet = new()
        {
            ApprovalRequestId = approvalRequestId,
            Source = source,
            Artifacts = artifacts,
            FreshPreflightPairSha256 = freshPreflightPairSha256,
        };
        packet.Validate();
        return packet;
    }

    internal byte[] CanonicalBytes()
    {
        Validate();
        return FirstSoundApprovalJsonV1.Serialize(this);
    }

    internal string Sha256()
    {
        byte[] canonical = CanonicalBytes();
        try { return RecoveryCard.Sha256Hex(canonical); }
        finally { CryptographicOperations.ZeroMemory(canonical); }
    }

    internal void Validate()
    {
        if (Source is null || Artifacts is null || Operations is null ||
            Code != PacketCode || Version != 1 ||
            !Guid.TryParseExact(ApprovalRequestId, "D", out _) ||
            OwnerRecoveryAccess != RecoveryAccessStatement ||
            OwnerVerificationMethod != VerificationMethod ||
            RunIdCreation != RunIdPolicy || MaxRuns != 1 ||
            Operations.Count != FixedOperations.Count)
        {
            throw new GateS2Exception("owner_approval_packet_invalid");
        }
        RecoveryCard.RequireGitObjectId(Source.S2SourceCommit);
        RecoveryCard.RequireGitObjectId(Source.S2SourceTree);
        RecoveryCard.RequireGitObjectId(Source.S1SourceCommit);
        RecoveryCard.RequireGitObjectId(Source.S1SourceTree);
        RecoveryCard.RequireGitObjectId(Source.S0SourceCommit);
        RecoveryCard.RequireGitObjectId(Source.S0SourceTree);
        RequireSha(Artifacts.ManifestSha256);
        RequireSha(Artifacts.InfSha256);
        RequireSha(Artifacts.CatSha256);
        RequireSha(Artifacts.SysSha256);
        RequireSha(FreshPreflightPairSha256);
        for (int index = 0; index < FixedOperations.Count; index++)
        {
            if (Operations[index] != FixedOperations[index])
            {
                throw new GateS2Exception("owner_approval_packet_invalid");
            }
        }
    }

    internal static void RequireSha(string value)
    {
        if (value is null || value.Length != 64 || value.Any(character =>
                character is not (>= '0' and <= '9') and not (>= 'a' and <= 'f')))
        {
            throw new GateS2Exception("owner_approval_packet_invalid");
        }
    }
}

internal sealed class FirstSoundOwnerGrantPayloadV1
{
    internal const string GrantCode = "WVAC_FIRST_SOUND_OWNER_GRANT_V1";

    [JsonPropertyOrder(0)]
    public string Code { get; init; } = GrantCode;
    [JsonPropertyOrder(1)]
    public int Version { get; init; } = 1;
    [JsonPropertyOrder(2)]
    public required string GrantId { get; init; }
    [JsonPropertyOrder(3)]
    public required string ApprovalRequestId { get; init; }
    [JsonPropertyOrder(4)]
    public required string PacketSha256 { get; init; }
    [JsonPropertyOrder(5)]
    public string OwnerVerificationMethod { get; init; } =
        FirstSoundApprovalPacketV1.VerificationMethod;
    [JsonPropertyOrder(6)]
    public required string IssuedAtUtc { get; init; }
    [JsonPropertyOrder(7)]
    public required string ExpiresAtUtc { get; init; }
    [JsonPropertyOrder(8)]
    public int MaxRuns { get; init; } = 1;
}

internal sealed class FirstSoundOwnerGrantEnvelopeV1
{
    internal const string EnvelopeCode = "WVAC_FIRST_SOUND_OWNER_GRANT_ENVELOPE_V1";
    internal const string SignatureAlgorithm = "ecdsa-p256-sha256-p1363";

    [JsonPropertyOrder(0)]
    public string Code { get; init; } = EnvelopeCode;
    [JsonPropertyOrder(1)]
    public int Version { get; init; } = 1;
    [JsonPropertyOrder(2)]
    public string SignatureAlgorithmName { get; init; } = SignatureAlgorithm;
    [JsonPropertyOrder(3)]
    public required string VerificationKeyIdSha256 { get; init; }
    [JsonPropertyOrder(4)]
    public required FirstSoundOwnerGrantPayloadV1 Grant { get; init; }
    [JsonPropertyOrder(5)]
    public required string SignatureBase64 { get; init; }
}

internal sealed class FirstSoundOwnerSyntheticTrustRootV1 : IDisposable
{
    private readonly ECDsa _key;

    private FirstSoundOwnerSyntheticTrustRootV1(ECDsa key, string keyIdSha256)
    {
        _key = key;
        VerificationKeyIdSha256 = keyIdSha256;
    }

    internal string VerificationKeyIdSha256 { get; }

    internal static FirstSoundOwnerSyntheticTrustRootV1 FromSubjectPublicKeyInfo(byte[] spki)
    {
        if (spki is null || spki.Length is < 64 or > 1024)
        {
            throw new GateS2Exception("owner_approval_trust_invalid");
        }
        ECDsa key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(spki, out int read);
            ECParameters parameters = key.ExportParameters(false);
            if (read != spki.Length || parameters.Curve.Oid.Value != "1.2.840.10045.3.1.7")
            {
                throw new GateS2Exception("owner_approval_trust_invalid");
            }
            return new FirstSoundOwnerSyntheticTrustRootV1(key, RecoveryCard.Sha256Hex(spki));
        }
        catch (GateS2Exception)
        {
            key.Dispose();
            throw;
        }
        catch
        {
            key.Dispose();
            throw new GateS2Exception("owner_approval_trust_invalid");
        }
    }

    internal bool Verify(byte[] payload, byte[] signature) => _key.VerifyData(
        payload,
        signature,
        HashAlgorithmName.SHA256,
        DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

    public void Dispose() => _key.Dispose();
}

internal sealed record SyntheticVerifiedFirstSoundOwnerGrantV1(
    string GrantId,
    string ApprovalRequestId,
    string PacketSha256,
    string ApprovalDigest,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc);

internal static class FirstSoundOwnerGrantSyntheticVerifierV1
{
    internal static readonly TimeSpan MaximumLifetime = TimeSpan.FromMinutes(15);
    internal static readonly TimeSpan MaximumFutureSkew = TimeSpan.FromMinutes(2);

    internal static SyntheticVerifiedFirstSoundOwnerGrantV1 Verify(
        byte[] envelopeBytes,
        FirstSoundApprovalPacketV1 expectedPacket,
        FirstSoundOwnerSyntheticTrustRootV1 trustRoot)
    {
        ArgumentNullException.ThrowIfNull(expectedPacket);
        ArgumentNullException.ThrowIfNull(trustRoot);
        FirstSoundOwnerGrantEnvelopeV1 envelope =
            FirstSoundApprovalJsonV1.ParseCanonical<FirstSoundOwnerGrantEnvelopeV1>(
                envelopeBytes,
                "owner_approval_invalid");
        FirstSoundOwnerGrantPayloadV1? grant = envelope.Grant;
        expectedPacket.Validate();
        if (grant is null || envelope.VerificationKeyIdSha256 is null ||
            envelope.SignatureBase64 is null ||
            envelope.Code != FirstSoundOwnerGrantEnvelopeV1.EnvelopeCode ||
            envelope.Version != 1 ||
            envelope.SignatureAlgorithmName != FirstSoundOwnerGrantEnvelopeV1.SignatureAlgorithm ||
            envelope.VerificationKeyIdSha256 != trustRoot.VerificationKeyIdSha256 ||
            grant.Code != FirstSoundOwnerGrantPayloadV1.GrantCode || grant.Version != 1 ||
            !Guid.TryParseExact(grant.GrantId, "D", out _) ||
            grant.ApprovalRequestId != expectedPacket.ApprovalRequestId ||
            grant.PacketSha256 != expectedPacket.Sha256() ||
            grant.OwnerVerificationMethod != FirstSoundApprovalPacketV1.VerificationMethod ||
            grant.MaxRuns != 1)
        {
            throw new GateS2Exception("owner_approval_binding_mismatch");
        }
        FirstSoundApprovalPacketV1.RequireSha(grant.PacketSha256);
        FirstSoundApprovalPacketV1.RequireSha(envelope.VerificationKeyIdSha256);
        DateTimeOffset issued = ParseUtc(grant.IssuedAtUtc);
        DateTimeOffset expires = ParseUtc(grant.ExpiresAtUtc);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (issued >= expires || expires - issued > MaximumLifetime ||
            issued > now + MaximumFutureSkew || now >= expires)
        {
            throw new GateS2Exception("owner_approval_expired");
        }

        byte[] payload = FirstSoundApprovalJsonV1.Serialize(grant);
        byte[] signature;
        try
        {
            signature = Convert.FromBase64String(envelope.SignatureBase64);
        }
        catch (FormatException)
        {
            CryptographicOperations.ZeroMemory(payload);
            throw new GateS2Exception("owner_approval_invalid");
        }
        try
        {
            if (signature.Length != 64 || !trustRoot.Verify(payload, signature))
            {
                throw new GateS2Exception("owner_approval_signature_invalid");
            }
            return new SyntheticVerifiedFirstSoundOwnerGrantV1(
                grant.GrantId,
                grant.ApprovalRequestId,
                grant.PacketSha256,
                RecoveryCard.Sha256Hex(payload),
                issued,
                expires);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
            CryptographicOperations.ZeroMemory(signature);
        }
    }

    private static DateTimeOffset ParseUtc(string value)
    {
        if (!DateTimeOffset.TryParseExact(
                value,
                "yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out DateTimeOffset parsed))
        {
            throw new GateS2Exception("owner_approval_invalid");
        }
        return parsed;
    }
}

internal sealed class FirstSoundOwnerApprovalSyntheticClaimV1
{
    internal const string ClaimCode = "WVAC_FIRST_SOUND_OWNER_APPROVAL_CLAIM_V1";

    [JsonPropertyOrder(0)]
    public string Code { get; init; } = ClaimCode;
    [JsonPropertyOrder(1)]
    public int Version { get; init; } = 1;
    [JsonPropertyOrder(2)]
    public required string GrantId { get; init; }
    [JsonPropertyOrder(3)]
    public required string ApprovalRequestId { get; init; }
    [JsonPropertyOrder(4)]
    public required string PacketSha256 { get; init; }
    [JsonPropertyOrder(5)]
    public required string ApprovalDigest { get; init; }
    [JsonPropertyOrder(6)]
    public required string RunId { get; init; }
    [JsonPropertyOrder(7)]
    public required string ConsumedAtUtc { get; init; }
    [JsonPropertyOrder(8)]
    public required string ClaimSha256 { get; init; }
}

internal sealed record SyntheticConsumedFirstSoundOwnerApprovalV1(
    string GrantId,
    string ApprovalRequestId,
    string PacketSha256,
    string ApprovalDigest,
    string SyntheticRunId);

internal sealed class FirstSoundOwnerApprovalSyntheticClaimStoreV1
{
    private readonly string _root;

    internal FirstSoundOwnerApprovalSyntheticClaimStoreV1(string root)
    {
        _root = Path.GetFullPath(root);
        PathGuard.RequireNoReparseComponents(_root);
        RequireSyntheticRoot(_root);
    }

    internal SyntheticConsumedFirstSoundOwnerApprovalV1 Consume(
        SyntheticVerifiedFirstSoundOwnerGrantV1 verified)
    {
        ArgumentNullException.ThrowIfNull(verified);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (now < verified.IssuedAtUtc || now >= verified.ExpiresAtUtc)
        {
            throw new GateS2Exception("owner_approval_expired");
        }
        EnsureProtectedRoot();
        string claimPath = ClaimPath(verified.ApprovalRequestId);
        if (File.Exists(claimPath) || Directory.Exists(claimPath))
        {
            throw new GateS2Exception("owner_approval_already_consumed_or_unknown");
        }

        string runId = Guid.NewGuid().ToString("D");
        string consumedAt = FormatUtc(now);
        FirstSoundOwnerApprovalSyntheticClaimV1 unsigned = Claim(
            verified,
            runId,
            consumedAt,
            new string('0', 64));
        byte[] unsignedBytes = FirstSoundApprovalJsonV1.Serialize(unsigned);
        string claimSha = RecoveryCard.Sha256Hex(unsignedBytes);
        CryptographicOperations.ZeroMemory(unsignedBytes);
        FirstSoundOwnerApprovalSyntheticClaimV1 claim = Claim(
            verified,
            runId,
            consumedAt,
            claimSha);
        byte[] bytes = FirstSoundApprovalJsonV1.Serialize(claim);
        bool created = false;
        try
        {
            using (FileStream stream = new(
                claimPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                4096,
                FileOptions.WriteThrough))
            {
                created = true;
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            ProtectedAcl.ProtectFile(claimPath);
            FirstSoundOwnerApprovalSyntheticClaimV1 readBack = ReadClaim(claimPath);
            if (readBack.GrantId != verified.GrantId ||
                readBack.ApprovalRequestId != verified.ApprovalRequestId ||
                readBack.PacketSha256 != verified.PacketSha256 ||
                readBack.ApprovalDigest != verified.ApprovalDigest ||
                readBack.RunId != runId || readBack.ConsumedAtUtc != consumedAt ||
                readBack.ClaimSha256 != claimSha)
            {
                throw new GateS2Exception("owner_approval_claim_unknown");
            }
            DateTimeOffset afterClaim = DateTimeOffset.UtcNow;
            if (afterClaim < verified.IssuedAtUtc || afterClaim >= verified.ExpiresAtUtc)
            {
                throw new GateS2Exception("owner_approval_claim_unknown");
            }
            return new SyntheticConsumedFirstSoundOwnerApprovalV1(
                verified.GrantId,
                verified.ApprovalRequestId,
                verified.PacketSha256,
                verified.ApprovalDigest,
                runId);
        }
        catch (IOException)
        {
            throw new GateS2Exception("owner_approval_already_consumed_or_unknown");
        }
        catch
        {
            if (created)
            {
                // A created or partially written claim is a permanent replay barrier.
                // Never remove it or mint a replacement Run ID after an uncertain outcome.
                throw new GateS2Exception("owner_approval_claim_unknown");
            }
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static FirstSoundOwnerApprovalSyntheticClaimV1 Claim(
        SyntheticVerifiedFirstSoundOwnerGrantV1 verified,
        string runId,
        string consumedAt,
        string claimSha256) => new()
    {
        GrantId = verified.GrantId,
        ApprovalRequestId = verified.ApprovalRequestId,
        PacketSha256 = verified.PacketSha256,
        ApprovalDigest = verified.ApprovalDigest,
        RunId = runId,
        ConsumedAtUtc = consumedAt,
        ClaimSha256 = claimSha256,
    };

    private FirstSoundOwnerApprovalSyntheticClaimV1 ReadClaim(string claimPath)
    {
        PathGuard.RequireNoReparseComponents(claimPath);
        ProtectedAcl.VerifyDirectory(_root);
        ProtectedAcl.VerifyFile(claimPath);
        byte[] bytes = File.ReadAllBytes(claimPath);
        try
        {
            FirstSoundOwnerApprovalSyntheticClaimV1 claim =
                FirstSoundApprovalJsonV1.ParseCanonical<FirstSoundOwnerApprovalSyntheticClaimV1>(
                    bytes,
                    "owner_approval_claim_unknown");
            if (claim.Code != FirstSoundOwnerApprovalSyntheticClaimV1.ClaimCode ||
                claim.Version != 1 ||
                !Guid.TryParseExact(claim.GrantId, "D", out _) ||
                !Guid.TryParseExact(claim.ApprovalRequestId, "D", out _) ||
                !Guid.TryParseExact(claim.RunId, "D", out _))
            {
                throw new GateS2Exception("owner_approval_claim_unknown");
            }
            FirstSoundApprovalPacketV1.RequireSha(claim.PacketSha256);
            FirstSoundApprovalPacketV1.RequireSha(claim.ApprovalDigest);
            FirstSoundApprovalPacketV1.RequireSha(claim.ClaimSha256);
            if (!DateTimeOffset.TryParseExact(
                    claim.ConsumedAtUtc,
                    "yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out _))
            {
                throw new GateS2Exception("owner_approval_claim_unknown");
            }
            FirstSoundOwnerApprovalSyntheticClaimV1 unsigned =
                claim.WithClaimSha(new string('0', 64));
            byte[] unsignedBytes = FirstSoundApprovalJsonV1.Serialize(unsigned);
            try
            {
                if (RecoveryCard.Sha256Hex(unsignedBytes) != claim.ClaimSha256)
                {
                    throw new GateS2Exception("owner_approval_claim_unknown");
                }
            }
            finally { CryptographicOperations.ZeroMemory(unsignedBytes); }
            return claim;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private void EnsureProtectedRoot()
    {
        PathGuard.RequireNoReparseComponents(_root);
        if (!Directory.Exists(_root))
        {
            Directory.CreateDirectory(_root);
            ProtectedAcl.ProtectDirectory(_root);
        }
        ProtectedAcl.VerifyDirectory(_root);
    }

    private string ClaimPath(string approvalRequestId)
    {
        if (!Guid.TryParseExact(approvalRequestId, "D", out _))
        {
            throw new GateS2Exception("owner_approval_invalid");
        }
        string path = Path.GetFullPath(Path.Combine(
            _root,
            approvalRequestId + ".claim.json"));
        string prefix = _root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            throw new GateS2Exception("unsafe_storage");
        }
        return path;
    }

    private static string FormatUtc(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    private static void RequireSyntheticRoot(string root)
    {
        string temp = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar) +
                      Path.DirectorySeparatorChar;
        if (!root.StartsWith(temp, StringComparison.OrdinalIgnoreCase))
        {
            throw new GateS2Exception("unsafe_synthetic_root");
        }
        DirectoryInfo? cursor = new(root);
        while (cursor is not null && cursor.FullName.StartsWith(
                   temp,
                   StringComparison.OrdinalIgnoreCase))
        {
            if (cursor.Parent is not null &&
                string.Equals(
                    cursor.Parent.FullName.TrimEnd(Path.DirectorySeparatorChar) +
                    Path.DirectorySeparatorChar,
                    temp,
                    StringComparison.OrdinalIgnoreCase) &&
                cursor.Name.StartsWith("wvac-s2-synthetic-", StringComparison.Ordinal))
            {
                return;
            }
            cursor = cursor.Parent;
        }
        throw new GateS2Exception("unsafe_synthetic_root");
    }
}

internal static class FirstSoundApprovalJsonV1
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        WriteIndented = false,
        MaxDepth = 24,
    };

    internal static byte[] Serialize<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value, Options);

    internal static T ParseCanonical<T>(byte[] bytes, string reason)
    {
        if (bytes is null || bytes.Length is < 2 or > 128 * 1024 ||
            bytes.AsSpan().IndexOf((byte)0) >= 0 || bytes.AsSpan().StartsWith(Encoding.UTF8.Preamble))
        {
            throw new GateS2Exception(reason);
        }
        try
        {
            using JsonDocument document = JsonDocument.Parse(bytes, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 24,
            });
            RequireNoDuplicates(document.RootElement);
            T parsed = JsonSerializer.Deserialize<T>(bytes, Options)
                ?? throw new GateS2Exception(reason);
            byte[] canonical = Serialize(parsed);
            try
            {
                if (!bytes.AsSpan().SequenceEqual(canonical))
                {
                    throw new GateS2Exception(reason);
                }
            }
            finally { CryptographicOperations.ZeroMemory(canonical); }
            return parsed;
        }
        catch (JsonException)
        {
            throw new GateS2Exception(reason);
        }
    }

    private static void RequireNoDuplicates(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            HashSet<string> names = new(StringComparer.Ordinal);
            foreach (JsonProperty property in element.EnumerateObject())
            {
                if (!names.Add(property.Name))
                {
                    throw new GateS2Exception("owner_approval_invalid");
                }
                RequireNoDuplicates(property.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in element.EnumerateArray()) RequireNoDuplicates(item);
        }
    }
}

internal static class FirstSoundApprovalSyntheticClaimV1Extensions
{
    internal static FirstSoundOwnerApprovalSyntheticClaimV1 WithClaimSha(
        this FirstSoundOwnerApprovalSyntheticClaimV1 claim,
        string claimSha256) => new()
    {
        Code = claim.Code,
        Version = claim.Version,
        GrantId = claim.GrantId,
        ApprovalRequestId = claim.ApprovalRequestId,
        PacketSha256 = claim.PacketSha256,
        ApprovalDigest = claim.ApprovalDigest,
        RunId = claim.RunId,
        ConsumedAtUtc = claim.ConsumedAtUtc,
        ClaimSha256 = claimSha256,
    };
}
