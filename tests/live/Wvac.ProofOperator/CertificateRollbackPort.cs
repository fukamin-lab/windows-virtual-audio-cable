using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal enum CertificateRollbackArtifact
{
    TrustedPublisher,
    Root,
    My,
    CngKey,
}

internal enum CertificateArtifactReadbackState
{
    NotApplicable,
    Absent,
    Exact,
    SelectorMismatch,
    Unknown,
}

internal sealed record CertificateArtifactReadback(
    CertificateArtifactReadbackState State,
    int? MatchCount,
    string? KeyPublicSha256 = null)
{
    public override string ToString() => nameof(CertificateArtifactReadback);
}

internal enum CertificateArtifactRemovalState
{
    Succeeded,
    NotNeeded,
    SelectorMismatch,
    Failed,
    OutcomeUnknown,
}

internal sealed record CertificateArtifactRemoval(
    CertificateArtifactRemovalState State)
{
    public override string ToString() => nameof(CertificateArtifactRemoval);
}

internal interface ICertificateRollbackNativeApi
{
    CertificateArtifactReadback ReadExact(
        CertificateRollbackArtifact artifact,
        CertificateRollbackBinding binding);

    CertificateArtifactRemoval RemoveExact(
        CertificateRollbackArtifact artifact,
        CertificateRollbackBinding binding);
}

internal sealed class CertificateRollbackBinding
{
    private string? _expectedKeyPublicSha256;

    internal CertificateRollbackBinding(
        string runId,
        string subject,
        string friendlyName,
        string? thumbprint,
        string? publicDerSha256,
        string keyContainerName,
        bool keyOwned,
        bool myOwned,
        bool rootOwned,
        bool trustedPublisherOwned)
    {
        RunId = runId;
        Subject = subject;
        FriendlyName = friendlyName;
        Thumbprint = thumbprint;
        PublicDerSha256 = publicDerSha256;
        KeyContainerName = keyContainerName;
        KeyOwned = keyOwned;
        MyOwned = myOwned;
        RootOwned = rootOwned;
        TrustedPublisherOwned = trustedPublisherOwned;
    }

    internal string RunId { get; }

    internal string Subject { get; }

    internal string FriendlyName { get; }

    internal string? Thumbprint { get; }

    internal string? PublicDerSha256 { get; }

    internal string KeyContainerName { get; }

    internal bool KeyOwned { get; }

    internal bool MyOwned { get; }

    internal bool RootOwned { get; }

    internal bool TrustedPublisherOwned { get; }

    internal bool HasCertificateIdentity =>
        Thumbprint is not null && PublicDerSha256 is not null;

    internal string? ExpectedKeyPublicSha256 => _expectedKeyPublicSha256;

    internal bool TryBindExpectedKeyPublicSha256(string value)
    {
        if (!ContractPatterns.IsSha256(value))
        {
            return false;
        }
        if (_expectedKeyPublicSha256 is null)
        {
            _expectedKeyPublicSha256 = value;
            return true;
        }
        return string.Equals(
            _expectedKeyPublicSha256,
            value,
            StringComparison.Ordinal);
    }

    internal bool Owns(CertificateRollbackArtifact artifact) => artifact switch
    {
        CertificateRollbackArtifact.TrustedPublisher => TrustedPublisherOwned,
        CertificateRollbackArtifact.Root => RootOwned,
        CertificateRollbackArtifact.My => MyOwned,
        CertificateRollbackArtifact.CngKey => KeyOwned,
        _ => false,
    };

    public override string ToString() => nameof(CertificateRollbackBinding);
}

internal sealed class WindowsCertificateRollbackPort : ICertificateRollbackPort
{
    private static readonly CertificateRollbackArtifact[] CleanupOrder =
    [
        CertificateRollbackArtifact.TrustedPublisher,
        CertificateRollbackArtifact.Root,
        CertificateRollbackArtifact.My,
        CertificateRollbackArtifact.CngKey,
    ];

    private readonly ICertificateRollbackNativeApi _nativeApi;

    internal WindowsCertificateRollbackPort()
        : this(new WindowsCertificateRollbackNativeApi())
    {
    }

    internal WindowsCertificateRollbackPort(ICertificateRollbackNativeApi nativeApi)
    {
        _nativeApi = nativeApi ?? throw new ArgumentNullException(nameof(nativeApi));
    }

    internal bool UsesExactWindowsNativeApi() =>
        _nativeApi.GetType() == typeof(WindowsCertificateRollbackNativeApi);

    public CertificateRollbackObservation RemoveOnceAndReadBack(
        ExactRollbackSelector selector)
    {
        ArgumentNullException.ThrowIfNull(selector);
        CertificateRollbackBinding binding = ParseBinding(selector.CloneJsonElement());
        var preRead = new List<(CertificateRollbackArtifact Artifact,
            CertificateArtifactReadback Readback)>();
        var removals = new List<(CertificateRollbackArtifact Artifact,
            CertificateArtifactRemoval Removal)>();

        foreach (CertificateRollbackArtifact artifact in CleanupOrder)
        {
            CertificateArtifactReadback readback = Observe(artifact, binding);
            preRead.Add((artifact, readback));
            if (!binding.Owns(artifact) ||
                readback.State != CertificateArtifactReadbackState.Exact)
            {
                continue;
            }

            CertificateArtifactRemoval removal;
            try
            {
                removal = _nativeApi.RemoveExact(artifact, binding);
            }
            catch
            {
                removal = new CertificateArtifactRemoval(
                    CertificateArtifactRemovalState.OutcomeUnknown);
            }
            removals.Add((artifact, removal));
        }

        var postRead = new List<(CertificateRollbackArtifact Artifact,
            CertificateArtifactReadback Readback)>();
        foreach (CertificateRollbackArtifact artifact in CleanupOrder)
        {
            postRead.Add((artifact, Observe(artifact, binding)));
        }

        CertificateReadbackState finalState = AggregateFinalState(postRead);
        bool unknown = preRead.Any(static item =>
                item.Readback.State == CertificateArtifactReadbackState.Unknown) ||
            removals.Any(static item =>
                item.Removal.State == CertificateArtifactRemovalState.OutcomeUnknown) ||
            finalState == CertificateReadbackState.Unknown;
        bool failed = preRead.Any(static item =>
                item.Readback.State == CertificateArtifactReadbackState.SelectorMismatch) ||
            removals.Any(static item => item.Removal.State is
                CertificateArtifactRemovalState.NotNeeded or
                CertificateArtifactRemovalState.SelectorMismatch or
                CertificateArtifactRemovalState.Failed) ||
            finalState is CertificateReadbackState.Residue or
                CertificateReadbackState.SelectorMismatch;
        CertificateRollbackInvocation invocation = unknown
            ? CertificateRollbackInvocation.OutcomeUnknown
            : failed
                ? CertificateRollbackInvocation.Failed
                : removals.Count == 0
                    ? CertificateRollbackInvocation.NotNeeded
                    : CertificateRollbackInvocation.Succeeded;
        int? exitCode = invocation == CertificateRollbackInvocation.Succeeded
            ? 0
            : null;
        return new CertificateRollbackObservation(
            invocation,
            exitCode,
            finalState,
            ReadbackSha256(preRead, removals, postRead));
    }

    private CertificateArtifactReadback Observe(
        CertificateRollbackArtifact artifact,
        CertificateRollbackBinding binding)
    {
        bool applicable = artifact == CertificateRollbackArtifact.CngKey
            ? binding.KeyOwned
            : binding.HasCertificateIdentity;
        if (!applicable)
        {
            return new CertificateArtifactReadback(
                CertificateArtifactReadbackState.NotApplicable,
                MatchCount: null);
        }

        try
        {
            CertificateArtifactReadback readback = _nativeApi.ReadExact(
                artifact,
                binding);
            if (!Enum.IsDefined(readback.State) ||
                readback.MatchCount is < 0 or > 16 ||
                (readback.State == CertificateArtifactReadbackState.Absent &&
                 readback.MatchCount != 0) ||
                (readback.State == CertificateArtifactReadbackState.Exact &&
                  readback.MatchCount != 1) ||
                (readback.State == CertificateArtifactReadbackState.NotApplicable) ||
                (readback.State == CertificateArtifactReadbackState.Exact &&
                 (readback.KeyPublicSha256 is null ||
                  !ContractPatterns.IsSha256(readback.KeyPublicSha256))) ||
                (readback.State != CertificateArtifactReadbackState.Exact &&
                 readback.KeyPublicSha256 is not null))
            {
                return new CertificateArtifactReadback(
                    CertificateArtifactReadbackState.Unknown,
                    MatchCount: null);
            }
            if (readback.State == CertificateArtifactReadbackState.Exact &&
                artifact != CertificateRollbackArtifact.CngKey &&
                !binding.TryBindExpectedKeyPublicSha256(
                    readback.KeyPublicSha256!))
            {
                return new CertificateArtifactReadback(
                    CertificateArtifactReadbackState.SelectorMismatch,
                    readback.MatchCount);
            }
            if (readback.State == CertificateArtifactReadbackState.Exact &&
                artifact == CertificateRollbackArtifact.CngKey &&
                binding.HasCertificateIdentity &&
                (binding.ExpectedKeyPublicSha256 is null ||
                 !string.Equals(
                     binding.ExpectedKeyPublicSha256,
                     readback.KeyPublicSha256,
                     StringComparison.Ordinal)))
            {
                return new CertificateArtifactReadback(
                    CertificateArtifactReadbackState.SelectorMismatch,
                    readback.MatchCount);
            }
            return readback;
        }
        catch
        {
            return new CertificateArtifactReadback(
                CertificateArtifactReadbackState.Unknown,
                MatchCount: null);
        }
    }

    private static CertificateReadbackState AggregateFinalState(
        IReadOnlyList<(CertificateRollbackArtifact Artifact,
            CertificateArtifactReadback Readback)> readbacks)
    {
        if (readbacks.Any(static item =>
                item.Readback.State == CertificateArtifactReadbackState.Unknown))
        {
            return CertificateReadbackState.Unknown;
        }
        if (readbacks.Any(static item =>
                item.Readback.State == CertificateArtifactReadbackState.SelectorMismatch))
        {
            return CertificateReadbackState.SelectorMismatch;
        }
        if (readbacks.Any(static item =>
                item.Readback.State == CertificateArtifactReadbackState.Exact))
        {
            return CertificateReadbackState.Residue;
        }
        return CertificateReadbackState.Absent;
    }

    private static string ReadbackSha256(
        IReadOnlyList<(CertificateRollbackArtifact Artifact,
            CertificateArtifactReadback Readback)> preRead,
        IReadOnlyList<(CertificateRollbackArtifact Artifact,
            CertificateArtifactRemoval Removal)> removals,
        IReadOnlyList<(CertificateRollbackArtifact Artifact,
            CertificateArtifactReadback Readback)> postRead)
    {
        static object ReadbackItem(
            (CertificateRollbackArtifact Artifact,
                CertificateArtifactReadback Readback) item) => new Dictionary<string, object?>
        {
            ["artifact"] = ArtifactName(item.Artifact),
            ["state"] = ReadbackStateName(item.Readback.State),
            ["matchCount"] = item.Readback.MatchCount,
        };
        JsonElement evidence = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_CERTIFICATE_ROLLBACK_READBACK_V1",
            ["preRead"] = preRead.Select(ReadbackItem).ToArray(),
            ["removals"] = removals.Select(static item => new Dictionary<string, object?>
            {
                ["artifact"] = ArtifactName(item.Artifact),
                ["state"] = RemovalStateName(item.Removal.State),
            }).ToArray(),
            ["postRead"] = postRead.Select(ReadbackItem).ToArray(),
        });
        byte[] canonical = StrictJson.Canonicalize(evidence);
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private static string ArtifactName(CertificateRollbackArtifact artifact) =>
        artifact switch
        {
            CertificateRollbackArtifact.TrustedPublisher => "TrustedPublisher",
            CertificateRollbackArtifact.Root => "Root",
            CertificateRollbackArtifact.My => "My",
            CertificateRollbackArtifact.CngKey => "CngKey",
            _ => "invalid",
        };

    private static string ReadbackStateName(CertificateArtifactReadbackState state) =>
        state switch
        {
            CertificateArtifactReadbackState.NotApplicable => "not-applicable",
            CertificateArtifactReadbackState.Absent => "absent",
            CertificateArtifactReadbackState.Exact => "exact",
            CertificateArtifactReadbackState.SelectorMismatch => "selector-mismatch",
            CertificateArtifactReadbackState.Unknown => "unknown",
            _ => "invalid",
        };

    private static string RemovalStateName(CertificateArtifactRemovalState state) =>
        state switch
        {
            CertificateArtifactRemovalState.Succeeded => "succeeded",
            CertificateArtifactRemovalState.NotNeeded => "not-needed",
            CertificateArtifactRemovalState.SelectorMismatch => "selector-mismatch",
            CertificateArtifactRemovalState.Failed => "failed",
            CertificateArtifactRemovalState.OutcomeUnknown => "outcome-unknown",
            _ => "invalid",
        };

    private static CertificateRollbackBinding ParseBinding(JsonElement selector)
    {
        Dictionary<string, JsonElement> envelope = StrictJson.RequireObject(
            selector,
            "schema",
            "runId",
            "manifestSha256",
            "forwardId",
            "inverseId",
            "targetScopeSha256",
            "sourceAndPackageBindingSha256",
            "selectorType",
            "selectorData");
        string runId = StrictJson.RequireString(envelope["runId"], 36);
        if (StrictJson.RequireString(envelope["schema"], 64) !=
                ContractConstants.RollbackSelectorSchema ||
            !Wvac.ProtectedReceipts.ContractPatterns.IsUuidV4(runId) ||
            StrictJson.RequireString(envelope["forwardId"], 32) !=
                "create-test-certificate" ||
            StrictJson.RequireString(envelope["inverseId"], 32) !=
                "remove-test-certificate" ||
            StrictJson.RequireString(envelope["selectorType"], 32) != "certificate")
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        _ = ManifestInput.RequireSha256(envelope["manifestSha256"]);
        _ = ManifestInput.RequireSha256(envelope["targetScopeSha256"]);
        _ = ManifestInput.RequireSha256(envelope["sourceAndPackageBindingSha256"]);

        string expectedSubject = $"CN=WVAC Test {runId}";
        string expectedFriendlyName = $"WVAC Test {runId}";
        string expectedKeyName = BindingDigests.CertificateKeyContainerName(runId);
        JsonElement data = envelope["selectorData"];
        if (data.ValueKind != JsonValueKind.Object)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return data.TryGetProperty("realization", out _)
            ? ParsePartialBinding(
                data,
                runId,
                expectedSubject,
                expectedFriendlyName,
                expectedKeyName)
            : ParseFullBinding(
                data,
                runId,
                expectedSubject,
                expectedFriendlyName,
                expectedKeyName);
    }

    private static CertificateRollbackBinding ParseFullBinding(
        JsonElement data,
        string runId,
        string expectedSubject,
        string expectedFriendlyName,
        string expectedKeyName)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            data,
            "subject",
            "friendlyName",
            "thumbprint",
            "publicDerSha256",
            "keyContainerSha256",
            "storeSetSha256");
        string thumbprint = StrictJson.RequireString(value["thumbprint"], 40);
        string publicDerSha256 = ManifestInput.RequireSha256(value["publicDerSha256"]);
        if (StrictJson.RequireString(value["subject"], 96) != expectedSubject ||
            StrictJson.RequireString(value["friendlyName"], 96) != expectedFriendlyName ||
            !Wvac.ProtectedReceipts.ContractPatterns.IsCertificateThumbprint(thumbprint) ||
            ManifestInput.RequireSha256(value["keyContainerSha256"]) !=
                BindingDigests.Utf8(expectedKeyName) ||
            ManifestInput.RequireSha256(value["storeSetSha256"]) !=
                BindingDigests.CertificateRollbackScope())
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return new CertificateRollbackBinding(
            runId,
            expectedSubject,
            expectedFriendlyName,
            thumbprint,
            publicDerSha256,
            expectedKeyName,
            keyOwned: true,
            myOwned: true,
            rootOwned: true,
            trustedPublisherOwned: true);
    }

    private static CertificateRollbackBinding ParsePartialBinding(
        JsonElement data,
        string runId,
        string expectedSubject,
        string expectedFriendlyName,
        string expectedKeyName)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            data,
            "realization",
            "subject",
            "friendlyName",
            "keyStorageProvider",
            "machineKey",
            "keyContainerName",
            "keyContainerSha256",
            "keyPresent",
            "myStorePresent",
            "rootStorePresent",
            "trustedPublisherStorePresent",
            "thumbprint",
            "publicDerSha256",
            "cleanupOrder");
        bool keyOwned = StrictJson.RequireBoolean(value["keyPresent"]);
        bool myOwned = StrictJson.RequireBoolean(value["myStorePresent"]);
        bool rootOwned = StrictJson.RequireBoolean(value["rootStorePresent"]);
        bool trustedOwned = StrictJson.RequireBoolean(
            value["trustedPublisherStorePresent"]);
        bool certificateOwned = myOwned || rootOwned || trustedOwned;
        string? thumbprint = value["thumbprint"].ValueKind == JsonValueKind.Null
            ? null
            : StrictJson.RequireString(value["thumbprint"], 40);
        string? publicDerSha256 = value["publicDerSha256"].ValueKind ==
                JsonValueKind.Null
            ? null
            : ManifestInput.RequireSha256(value["publicDerSha256"]);
        string[] cleanupOrder = value["cleanupOrder"].ValueKind == JsonValueKind.Array
            ? value["cleanupOrder"].EnumerateArray()
                .Select(static item => StrictJson.RequireString(item, 32))
                .ToArray()
            : [];
        if (StrictJson.RequireString(value["realization"], 16) != "partial" ||
            StrictJson.RequireString(value["subject"], 96) != expectedSubject ||
            StrictJson.RequireString(value["friendlyName"], 96) != expectedFriendlyName ||
            StrictJson.RequireString(value["keyStorageProvider"], 64) !=
                "Microsoft Software Key Storage Provider" ||
            !StrictJson.RequireBoolean(value["machineKey"]) ||
            StrictJson.RequireString(value["keyContainerName"], 64) != expectedKeyName ||
            ManifestInput.RequireSha256(value["keyContainerSha256"]) !=
                BindingDigests.Utf8(expectedKeyName) ||
            (certificateOwned && !keyOwned) ||
            (rootOwned && !myOwned) ||
            (trustedOwned && !rootOwned) ||
            (certificateOwned &&
                (thumbprint is null || publicDerSha256 is null ||
                 !Wvac.ProtectedReceipts.ContractPatterns.IsCertificateThumbprint(thumbprint))) ||
            (!certificateOwned && (thumbprint is not null || publicDerSha256 is not null)) ||
            !cleanupOrder.SequenceEqual(
                new[] { "TrustedPublisher", "Root", "My", "CngKey" },
                StringComparer.Ordinal))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return new CertificateRollbackBinding(
            runId,
            expectedSubject,
            expectedFriendlyName,
            thumbprint,
            publicDerSha256,
            expectedKeyName,
            keyOwned,
            myOwned,
            rootOwned,
            trustedOwned);
    }
}

internal sealed class WindowsCertificateRollbackNativeApi : ICertificateRollbackNativeApi
{
    private static readonly CngProvider SoftwareKeyStorageProvider =
        CngProvider.MicrosoftSoftwareKeyStorageProvider;
    private const CngKeyOpenOptions MachineKeyOptions =
        CngKeyOpenOptions.MachineKey | CngKeyOpenOptions.Silent;

    public CertificateArtifactReadback ReadExact(
        CertificateRollbackArtifact artifact,
        CertificateRollbackBinding binding)
    {
        ArgumentNullException.ThrowIfNull(binding);
        return artifact == CertificateRollbackArtifact.CngKey
            ? ReadKey(binding)
            : ReadCertificate(artifact, binding, writable: false, remove: false).Readback;
    }

    public CertificateArtifactRemoval RemoveExact(
        CertificateRollbackArtifact artifact,
        CertificateRollbackBinding binding)
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (!binding.Owns(artifact))
        {
            return new CertificateArtifactRemoval(
                CertificateArtifactRemovalState.SelectorMismatch);
        }

        try
        {
            if (artifact == CertificateRollbackArtifact.CngKey)
            {
                if (!CngKey.Exists(
                        binding.KeyContainerName,
                        SoftwareKeyStorageProvider,
                        MachineKeyOptions))
                {
                    return new CertificateArtifactRemoval(
                        CertificateArtifactRemovalState.NotNeeded);
                }
                using CngKey key = CngKey.Open(
                    binding.KeyContainerName,
                    SoftwareKeyStorageProvider,
                    MachineKeyOptions);
                if (!IsExactKey(key, binding.KeyContainerName))
                {
                    return new CertificateArtifactRemoval(
                        CertificateArtifactRemovalState.SelectorMismatch);
                }
                if (binding.HasCertificateIdentity &&
                    (binding.ExpectedKeyPublicSha256 is null ||
                     !string.Equals(
                         binding.ExpectedKeyPublicSha256,
                         CngPublicKeySha256(key),
                         StringComparison.Ordinal)))
                {
                    return new CertificateArtifactRemoval(
                        CertificateArtifactRemovalState.SelectorMismatch);
                }
                key.Delete();
                return new CertificateArtifactRemoval(
                    CertificateArtifactRemovalState.Succeeded);
            }

            return ReadCertificate(artifact, binding, writable: true, remove: true).Removal!;
        }
        catch
        {
            return new CertificateArtifactRemoval(
                CertificateArtifactRemovalState.OutcomeUnknown);
        }
    }

    private static CertificateArtifactReadback ReadKey(
        CertificateRollbackBinding binding)
    {
        try
        {
            if (!CngKey.Exists(
                    binding.KeyContainerName,
                    SoftwareKeyStorageProvider,
                    MachineKeyOptions))
            {
                return new CertificateArtifactReadback(
                    CertificateArtifactReadbackState.Absent,
                    MatchCount: 0);
            }
            using CngKey key = CngKey.Open(
                binding.KeyContainerName,
                SoftwareKeyStorageProvider,
                MachineKeyOptions);
            bool exact = IsExactKey(key, binding.KeyContainerName);
            return new CertificateArtifactReadback(
                exact
                    ? CertificateArtifactReadbackState.Exact
                    : CertificateArtifactReadbackState.SelectorMismatch,
                MatchCount: 1,
                KeyPublicSha256: exact ? CngPublicKeySha256(key) : null);
        }
        catch
        {
            return new CertificateArtifactReadback(
                CertificateArtifactReadbackState.Unknown,
                MatchCount: null);
        }
    }

    private static (
        CertificateArtifactReadback Readback,
        CertificateArtifactRemoval? Removal) ReadCertificate(
            CertificateRollbackArtifact artifact,
            CertificateRollbackBinding binding,
            bool writable,
            bool remove)
    {
        if (!binding.HasCertificateIdentity)
        {
            return (
                new CertificateArtifactReadback(
                    CertificateArtifactReadbackState.NotApplicable,
                    MatchCount: null),
                remove
                    ? new CertificateArtifactRemoval(
                        CertificateArtifactRemovalState.SelectorMismatch)
                    : null);
        }

        try
        {
            using X509Store store = new(
                StoreNameFor(artifact),
                StoreLocation.LocalMachine);
            store.Open(writable ? OpenFlags.ReadWrite : OpenFlags.ReadOnly);
            X509Certificate2Collection certificates = store.Certificates;
            X509Certificate2[] matches = certificates
                .Where(certificate => string.Equals(
                    certificate.Thumbprint,
                    binding.Thumbprint,
                    StringComparison.Ordinal))
                .ToArray();
            try
            {
                if (matches.Length == 0)
                {
                    return (
                        new CertificateArtifactReadback(
                            CertificateArtifactReadbackState.Absent,
                            MatchCount: 0),
                        remove
                            ? new CertificateArtifactRemoval(
                                CertificateArtifactRemovalState.NotNeeded)
                            : null);
                }

                string? keyPublicSha256 = null;
                bool exact = matches.Length == 1 &&
                    TryMatchExactCertificate(
                        matches[0],
                        artifact,
                        binding,
                        out keyPublicSha256);
                CertificateArtifactReadback readback = new(
                    exact
                        ? CertificateArtifactReadbackState.Exact
                        : CertificateArtifactReadbackState.SelectorMismatch,
                    Math.Min(matches.Length, 16),
                    exact ? keyPublicSha256 : null);
                if (!remove)
                {
                    return (readback, null);
                }
                if (!exact)
                {
                    return (
                        readback,
                        new CertificateArtifactRemoval(
                            CertificateArtifactRemovalState.SelectorMismatch));
                }

                store.Remove(matches[0]);
                return (
                    readback,
                    new CertificateArtifactRemoval(
                        CertificateArtifactRemovalState.Succeeded));
            }
            finally
            {
                foreach (X509Certificate2 certificate in certificates)
                {
                    certificate.Dispose();
                }
            }
        }
        catch
        {
            return (
                new CertificateArtifactReadback(
                    CertificateArtifactReadbackState.Unknown,
                    MatchCount: null),
                remove
                    ? new CertificateArtifactRemoval(
                        CertificateArtifactRemovalState.OutcomeUnknown)
                    : null);
        }
    }

    private static bool TryMatchExactCertificate(
        X509Certificate2 certificate,
        CertificateRollbackArtifact artifact,
        CertificateRollbackBinding binding,
        out string? keyPublicSha256)
    {
        keyPublicSha256 = null;
        // Thumbprint is the fixed lookup key and DER is the full public-object
        // binding. Subject/friendly-name family scans are deliberately absent.
        if (StrictJson.Sha256Hex(certificate.RawData) != binding.PublicDerSha256)
        {
            return false;
        }

        using RSA? publicKey = certificate.GetRSAPublicKey();
        if (publicKey is not RSACng publicRsaCng)
        {
            return false;
        }
        string certificatePublicSha256 = CngPublicKeySha256(publicRsaCng.Key);

        if (artifact != CertificateRollbackArtifact.My)
        {
            if (certificate.HasPrivateKey)
            {
                return false;
            }
            keyPublicSha256 = certificatePublicSha256;
            return true;
        }
        if (!certificate.HasPrivateKey)
        {
            return false;
        }
        using RSA? privateKey = certificate.GetRSAPrivateKey();
        if (privateKey is not RSACng privateRsaCng ||
            !IsExactKey(privateRsaCng.Key, binding.KeyContainerName) ||
            !string.Equals(
                certificatePublicSha256,
                CngPublicKeySha256(privateRsaCng.Key),
                StringComparison.Ordinal))
        {
            return false;
        }
        keyPublicSha256 = certificatePublicSha256;
        return true;
    }

    private static string CngPublicKeySha256(CngKey key)
    {
        byte[] publicBlob = key.Export(CngKeyBlobFormat.GenericPublicBlob);
        try
        {
            return StrictJson.Sha256Hex(publicBlob);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicBlob);
        }
    }

    private static bool IsExactKey(CngKey key, string expectedName) =>
        string.Equals(key.KeyName, expectedName, StringComparison.Ordinal) &&
        string.Equals(
            key.Provider?.Provider,
            SoftwareKeyStorageProvider.Provider,
            StringComparison.Ordinal) &&
        key.IsMachineKey &&
        key.AlgorithmGroup == CngAlgorithmGroup.Rsa &&
        key.KeySize == 3072 &&
        key.ExportPolicy == CngExportPolicies.None;

    private static StoreName StoreNameFor(CertificateRollbackArtifact artifact) =>
        artifact switch
        {
            CertificateRollbackArtifact.TrustedPublisher => StoreName.TrustedPublisher,
            CertificateRollbackArtifact.Root => StoreName.Root,
            CertificateRollbackArtifact.My => StoreName.My,
            _ => throw new ArgumentOutOfRangeException(nameof(artifact)),
        };
}
