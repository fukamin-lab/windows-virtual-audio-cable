using System.Security.Cryptography;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal enum SignedAssetsCreationState
{
    Complete,
    Partial,
    Unknown,
}

internal sealed class SignedAssetsCreationObservation : IDisposable
{
    internal SignedAssetsCreationObservation(
        SignedAssetsCreationState state,
        string evidenceSha256,
        ProtectedPackageWorkspaceLease? workspace)
    {
        State = state;
        EvidenceSha256 = evidenceSha256;
        Workspace = workspace;
    }

    internal SignedAssetsCreationState State { get; }

    internal string EvidenceSha256 { get; }

    internal ProtectedPackageWorkspaceLease? Workspace { get; private set; }

    internal ProtectedPackageWorkspaceLease TakeWorkspace()
    {
        if (State != SignedAssetsCreationState.Complete || Workspace is null)
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        ProtectedPackageWorkspaceLease result = Workspace;
        Workspace = null;
        return result;
    }

    public void Dispose()
    {
        Workspace?.Dispose();
        Workspace = null;
    }

    public override string ToString() => nameof(SignedAssetsCreationObservation);
}

internal interface ISignedAssetsCreationPort
{
    ValueTask<SignedAssetsCreationObservation> CreateOnceAndVerifyAsync(
        ReceiptOperatorFacade receiptAuthority,
        StoredManifest manifest,
        ExactRollbackSelector certificateSelector,
        CancellationToken cancellationToken);
}

internal sealed class UnavailableSignedAssetsCreationPort : ISignedAssetsCreationPort
{
    internal static UnavailableSignedAssetsCreationPort Instance { get; } = new();

    private UnavailableSignedAssetsCreationPort()
    {
    }

    public ValueTask<SignedAssetsCreationObservation> CreateOnceAndVerifyAsync(
        ReceiptOperatorFacade receiptAuthority,
        StoredManifest manifest,
        ExactRollbackSelector certificateSelector,
        CancellationToken cancellationToken) =>
        throw new OperatorException(OperatorReason.MutationNotImplemented);
}

internal sealed class WindowsSignedAssetsCreationPort : ISignedAssetsCreationPort
{
    private const string EvidenceSchema = "WVAC_SIGNED_ASSETS_CREATION_V1";
    private readonly IDriverPackageRollbackProcessSessionFactory _sessionFactory;
    private readonly IFixedFileIdentityReader _identityReader;
    private readonly string _packageRoot;
    private static readonly object RequestAuthorityIssuer = new();

    internal sealed class RequestAuthority
    {
        private readonly ProtectedPackageWorkspaceLease _workspace;

        internal RequestAuthority(
            object issuer,
            ProtectedPackageWorkspaceLease workspace,
            string certificateThumbprint)
        {
            if (!ReferenceEquals(issuer, RequestAuthorityIssuer))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            _workspace = workspace;
            CertificateThumbprint = certificateThumbprint;
        }

        internal string CertificateThumbprint { get; }

        internal string RequirePackageDirectory()
        {
            string infDirectory = Path.GetDirectoryName(_workspace.InfPath) ??
                throw new OperatorException(OperatorReason.ProcessRejected);
            string sysDirectory = Path.GetDirectoryName(_workspace.SysPath) ??
                throw new OperatorException(OperatorReason.ProcessRejected);
            string catDirectory = Path.GetDirectoryName(_workspace.CatPath) ??
                throw new OperatorException(OperatorReason.ProcessRejected);
            if (!string.Equals(infDirectory, sysDirectory, StringComparison.Ordinal) ||
                !string.Equals(infDirectory, catDirectory, StringComparison.Ordinal) ||
                !string.Equals(Path.GetFileName(_workspace.InfPath),
                    "VirtualAudioCable.inf", StringComparison.Ordinal) ||
                !string.Equals(Path.GetFileName(_workspace.SysPath),
                    "wvac.sys", StringComparison.Ordinal) ||
                !string.Equals(Path.GetFileName(_workspace.CatPath),
                    "wvac.cat", StringComparison.Ordinal))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            return infDirectory;
        }
    }

    internal WindowsSignedAssetsCreationPort()
        : this(
            new ProductionDriverPackageRollbackProcessSessionFactory(),
            new WindowsFixedFileIdentityReader(),
            ProductionPackageRoot())
    {
    }

    internal WindowsSignedAssetsCreationPort(
        IDriverPackageRollbackProcessSessionFactory sessionFactory,
        IFixedFileIdentityReader identityReader,
        string packageRoot)
    {
        _sessionFactory = sessionFactory ?? throw new ArgumentNullException(nameof(sessionFactory));
        _identityReader = identityReader ?? throw new ArgumentNullException(nameof(identityReader));
        _packageRoot = RequirePackageRoot(packageRoot);
    }

    internal bool UsesExactProductionDependencies() =>
        _sessionFactory.GetType() == typeof(ProductionDriverPackageRollbackProcessSessionFactory) &&
        _identityReader.GetType() == typeof(WindowsFixedFileIdentityReader) &&
        string.Equals(_packageRoot, ProductionPackageRoot(), StringComparison.Ordinal);

    public async ValueTask<SignedAssetsCreationObservation> CreateOnceAndVerifyAsync(
        ReceiptOperatorFacade receiptAuthority,
        StoredManifest manifest,
        ExactRollbackSelector certificateSelector,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(receiptAuthority);
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(certificateSelector);
        cancellationToken.ThrowIfCancellationRequested();

        string thumbprint = ParseCertificateThumbprint(certificateSelector, manifest);
        SourcePackage source;
        try
        {
            source = ReadSource(manifest);
        }
        catch
        {
            return Observation(SignedAssetsCreationState.Partial, [], null);
        }

        using (source)
        {
            ProtectedPackageWorkspaceLease? workspace = null;
            try
            {
                workspace = receiptAuthority.CreateProtectedPackageWorkspace(
                    source.Inf,
                    source.Sys,
                    source.Cat);
                IDriverPackageRollbackProcessSession? session = await _sessionFactory.OpenAsync(
                    manifest.ApprovedPinSetSha256,
                    cancellationToken).ConfigureAwait(false);
                if (session is null)
                {
                    workspace.Dispose();
                    return Observation(SignedAssetsCreationState.Partial, [], null);
                }

                List<OperationEvidence> evidence = [];
                SignedAssetsCreationState sequenceState;
                RequestAuthority authority = new(
                    RequestAuthorityIssuer,
                    workspace,
                    thumbprint);
                using (session)
                {
                    sequenceState = await RunSigningSequenceAsync(
                        session,
                        workspace,
                        authority,
                        evidence,
                        cancellationToken).ConfigureAwait(false);
                }
                if (sequenceState != SignedAssetsCreationState.Complete)
                {
                    workspace.Dispose();
                    return Observation(sequenceState, evidence, null);
                }

                using SignedPackageAsset candidate = workspace.InspectCandidate();
                using SourcePackage after = ReadSource(manifest);
                if (!source.SameHashes(after) ||
                    !string.Equals(candidate.InfSha256, source.InfSha256, StringComparison.Ordinal))
                {
                    workspace.Dispose();
                    return Observation(SignedAssetsCreationState.Partial, evidence, null);
                }

                string digest = EvidenceSha256(
                    SignedAssetsCreationState.Complete,
                    evidence,
                    manifest,
                    candidate);
                return new SignedAssetsCreationObservation(
                    SignedAssetsCreationState.Complete,
                    digest,
                    workspace);
            }
            catch (OperationCanceledException)
            {
                workspace?.Dispose();
                throw;
            }
            catch
            {
                workspace?.Dispose();
                return Observation(SignedAssetsCreationState.Partial, [], null);
            }
        }
    }

    private static async ValueTask<SignedAssetsCreationState> RunSigningSequenceAsync(
        IDriverPackageRollbackProcessSession session,
        ProtectedPackageWorkspaceLease workspace,
        RequestAuthority authority,
        List<OperationEvidence> evidence,
        CancellationToken cancellationToken)
    {
        if (!await RunRequiredAsync(
                session,
                FixedProcessCatalog.CreateSignRunCopySys(authority),
                evidence,
                cancellationToken).ConfigureAwait(false))
        {
            return StateFor(evidence);
        }

        File.Delete(workspace.CatPath);
        if (File.Exists(workspace.CatPath) ||
            !await RunRequiredAsync(
                session,
                FixedProcessCatalog.CreateRegenerateRunCopyCatalog(authority),
                evidence,
                cancellationToken).ConfigureAwait(false))
        {
            return StateFor(evidence);
        }
        ProtectedAcl.ProtectFile(workspace.CatPath);
        FixedProcessRequest[] remaining =
        [
            FixedProcessCatalog.CreateSignRunCopyCatalog(authority),
            FixedProcessCatalog.CreateVerifyRunCopySysSignature(authority),
            FixedProcessCatalog.CreateVerifyRunCopyCatalogSignature(authority),
            FixedProcessCatalog.CreateVerifyRunCopySysCatalogMembership(authority),
            FixedProcessCatalog.CreateVerifyRunCopyInfCatalogMembership(authority),
        ];
        foreach (FixedProcessRequest request in remaining)
        {
            if (!await RunRequiredAsync(
                    session,
                    request,
                    evidence,
                    cancellationToken).ConfigureAwait(false))
            {
                return StateFor(evidence);
            }
        }
        return SignedAssetsCreationState.Complete;
    }

    private static async ValueTask<bool> RunRequiredAsync(
        IDriverPackageRollbackProcessSession session,
        FixedProcessRequest request,
        List<OperationEvidence> evidence,
        CancellationToken cancellationToken)
    {
        using ProcessExecutionResult result = await session.RunAsync(
            request,
            cancellationToken).ConfigureAwait(false);
        evidence.Add(new OperationEvidence(
            request.Operation,
            result.Status,
            result.ExitCode,
            result.StdoutBytes,
            result.StdoutSha256,
            result.StderrBytes,
            result.StderrSha256,
            result.ProcessMayBeAlive,
            result.ExitDrainUncertain,
            result.ProcessMayHaveRun));
        return result.Status == ProcessExecutionStatus.Completed &&
            result.ExitCode == 0 &&
            !result.ProcessMayBeAlive &&
            !result.ExitDrainUncertain &&
            result.ProcessMayHaveRun;
    }

    private SourcePackage ReadSource(StoredManifest manifest)
    {
        SourceFile inf = ReadSourceFile("inf", "VirtualAudioCable.inf");
        SourceFile? sys = null;
        SourceFile? cat = null;
        try
        {
            sys = ReadSourceFile("sys", "wvac.sys");
            cat = ReadSourceFile("cat", "wvac.cat");
            SourcePackage result = new(inf, sys, cat);
            inf = null!;
            sys = null;
            cat = null;
            if (!manifest.PackageSha256.TryGetValue("inf", out string? infHash) ||
                !manifest.PackageSha256.TryGetValue("sys", out string? sysHash) ||
                !manifest.PackageSha256.TryGetValue("cat", out string? catHash) ||
                !string.Equals(result.InfSha256, infHash, StringComparison.Ordinal) ||
                !string.Equals(result.SysSha256, sysHash, StringComparison.Ordinal) ||
                !string.Equals(result.CatSha256, catHash, StringComparison.Ordinal))
            {
                result.Dispose();
                throw new OperatorException(OperatorReason.PinGateFailed);
            }
            return result;
        }
        finally
        {
            inf?.Dispose();
            sys?.Dispose();
            cat?.Dispose();
        }
    }

    private SourceFile ReadSourceFile(string logicalId, string name)
    {
        string path = Path.Combine(_packageRoot, name);
        using IFixedFileIdentityLease lease = _identityReader.OpenVerified(
            new FixedBindingPath($"signed-assets/source/{logicalId}", path,
                FixedBindingPathKind.File));
        byte[] bytes = File.ReadAllBytes(path);
        if (!lease.ConfirmCurrent() ||
            !string.Equals(lease.Identity.Sha256, StrictJson.Sha256Hex(bytes),
                StringComparison.Ordinal))
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new OperatorException(OperatorReason.PinGateFailed);
        }
        return new SourceFile(bytes, lease.Identity.Sha256);
    }

    private static SignedAssetsCreationObservation Observation(
        SignedAssetsCreationState state,
        IReadOnlyList<OperationEvidence> evidence,
        ProtectedPackageWorkspaceLease? workspace) =>
        new(state, EvidenceSha256(state, evidence, manifest: null, package: null), workspace);

    private static SignedAssetsCreationState StateFor(IReadOnlyList<OperationEvidence> evidence) =>
        evidence.Any(static value => value.ProcessMayBeAlive || value.ExitDrainUncertain)
            ? SignedAssetsCreationState.Unknown
            : SignedAssetsCreationState.Partial;

    private static string EvidenceSha256(
        SignedAssetsCreationState state,
        IReadOnlyList<OperationEvidence> evidence,
        StoredManifest? manifest,
        SignedPackageAsset? package)
    {
        JsonElement value = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = EvidenceSchema,
            ["state"] = state.ToString(),
            ["runBindingSha256"] = manifest is null ? null : BindingDigests.Utf8(manifest.RunId),
            ["canonicalPackageBindingSha256"] = manifest is null
                ? null
                : BindingDigests.Package(manifest),
            ["operations"] = evidence.Select(static operation => operation.ToJson()).ToArray(),
            ["result"] = package is null ? null : new Dictionary<string, object?>
            {
                ["infSha256"] = package.InfSha256,
                ["sysSha256"] = package.SysSha256,
                ["catSha256"] = package.CatSha256,
            },
        });
        byte[] canonical = StrictJson.Canonicalize(value);
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private static string ParseCertificateThumbprint(
        ExactRollbackSelector owner,
        StoredManifest manifest)
    {
        Dictionary<string, JsonElement> envelope = StrictJson.RequireObject(
            owner.CloneJsonElement(),
            "schema", "runId", "manifestSha256", "forwardId", "inverseId",
            "targetScopeSha256", "sourceAndPackageBindingSha256", "selectorType",
            "selectorData");
        if (StrictJson.RequireString(envelope["schema"], 64) !=
                ContractConstants.RollbackSelectorSchema ||
            StrictJson.RequireString(envelope["runId"], 36) != manifest.RunId ||
            StrictJson.RequireString(envelope["forwardId"], 32) != "create-test-certificate" ||
            StrictJson.RequireString(envelope["inverseId"], 32) != "remove-test-certificate" ||
            StrictJson.RequireString(envelope["selectorType"], 32) != "certificate" ||
            ManifestInput.RequireSha256(envelope["targetScopeSha256"]) !=
                manifest.TargetScopeSha256 ||
            ManifestInput.RequireSha256(envelope["sourceAndPackageBindingSha256"]) !=
                BindingDigests.SourceAndPackage(manifest))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        Dictionary<string, JsonElement> data = StrictJson.RequireObject(
            envelope["selectorData"],
            "subject", "friendlyName", "thumbprint", "publicDerSha256",
            "keyContainerSha256", "storeSetSha256");
        string thumbprint = StrictJson.RequireString(data["thumbprint"], 40);
        if (!Wvac.ProtectedReceipts.ContractPatterns.IsCertificateThumbprint(thumbprint) ||
            StrictJson.RequireString(data["subject"], 96) != $"CN=WVAC Test {manifest.RunId}" ||
            StrictJson.RequireString(data["friendlyName"], 96) !=
                $"WVAC Test {manifest.RunId}" ||
            ManifestInput.RequireSha256(data["keyContainerSha256"]) !=
                BindingDigests.Utf8(BindingDigests.CertificateKeyContainerName(manifest.RunId)) ||
            ManifestInput.RequireSha256(data["storeSetSha256"]) !=
                BindingDigests.CertificateRollbackScope())
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        _ = ManifestInput.RequireSha256(data["publicDerSha256"]);
        return thumbprint;
    }

    private static string ProductionPackageRoot()
    {
        string output = Path.GetFullPath(AppContext.BaseDirectory)
            .TrimEnd(Path.DirectorySeparatorChar);
        DirectoryInfo? root = new(output);
        for (int index = 0; index < 7; index++)
        {
            root = root?.Parent;
        }
        if (root is null)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        return RequirePackageRoot(Path.Combine(
            root.FullName, "driver", "out", "package", "Release", "Package"));
    }

    private static string RequirePackageRoot(string value)
    {
        string exact = Path.GetFullPath(value).TrimEnd(Path.DirectorySeparatorChar);
        if (!Path.IsPathFullyQualified(value) ||
            !string.Equals(exact, value.TrimEnd(Path.DirectorySeparatorChar),
                StringComparison.Ordinal) ||
            !string.Equals(new DirectoryInfo(exact).Name, "Package", StringComparison.Ordinal))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        return exact;
    }

    private sealed record OperationEvidence(
        FixedProcessOperation Operation,
        ProcessExecutionStatus Status,
        int? ExitCode,
        long StdoutBytes,
        string StdoutSha256,
        long StderrBytes,
        string StderrSha256,
        bool ProcessMayBeAlive,
        bool ExitDrainUncertain,
        bool ProcessMayHaveRun)
    {
        internal Dictionary<string, object?> ToJson() => new()
        {
            ["operation"] = Operation.ToString(),
            ["status"] = Status.ToString(),
            ["exitCode"] = ExitCode,
            ["stdoutBytes"] = StdoutBytes,
            ["stdoutSha256"] = StdoutSha256,
            ["stderrBytes"] = StderrBytes,
            ["stderrSha256"] = StderrSha256,
            ["processMayBeAlive"] = ProcessMayBeAlive,
            ["exitDrainUncertain"] = ExitDrainUncertain,
            ["processMayHaveRun"] = ProcessMayHaveRun,
        };
    }

    private sealed class SourceFile : IDisposable
    {
        internal SourceFile(byte[] bytes, string sha256)
        {
            Bytes = bytes;
            Sha256 = sha256;
        }
        internal byte[] Bytes { get; }
        internal string Sha256 { get; }
        public void Dispose() => CryptographicOperations.ZeroMemory(Bytes);
    }

    private sealed class SourcePackage : IDisposable
    {
        private readonly SourceFile _inf;
        private readonly SourceFile _sys;
        private readonly SourceFile _cat;
        internal SourcePackage(SourceFile inf, SourceFile sys, SourceFile cat)
        {
            _inf = inf;
            _sys = sys;
            _cat = cat;
        }
        internal byte[] Inf => _inf.Bytes;
        internal byte[] Sys => _sys.Bytes;
        internal byte[] Cat => _cat.Bytes;
        internal string InfSha256 => _inf.Sha256;
        internal string SysSha256 => _sys.Sha256;
        internal string CatSha256 => _cat.Sha256;
        internal bool SameHashes(SourcePackage other) =>
            InfSha256 == other.InfSha256 && SysSha256 == other.SysSha256 &&
            CatSha256 == other.CatSha256;
        public void Dispose()
        {
            _inf.Dispose();
            _sys.Dispose();
            _cat.Dispose();
        }
    }
}
