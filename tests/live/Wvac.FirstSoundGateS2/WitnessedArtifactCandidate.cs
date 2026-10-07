using System.Security.Cryptography;
using System.Text;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// A separate caller-supplied tooling binding. The reader does not authenticate Git/remote state.
internal sealed record WitnessedToolingSource(string Commit, string Tree);

// Read-only custody of one explicit unsigned candidate. No approval/card/install/signing API.
internal sealed class WitnessedArtifactCandidate : IDisposable
{
    private readonly List<IFixedFileIdentityLease> _leases;
    private readonly WitnessedToolingSource _tooling;
    private bool _invalid;
    private bool _disposed;

    private WitnessedArtifactCandidate(List<IFixedFileIdentityLease> leases, WitnessedToolingSource tooling)
    {
        _leases = leases;
        _tooling = tooling;
    }

    internal static WitnessedArtifactCandidate OpenCurrent(string root,
        WitnessedToolingSource expectedTooling, WitnessedToolingSource observedTooling,
        WitnessedNamespaceDiagnostics? diagnostics = null) =>
        OpenCore(root, expectedTooling, observedTooling, new WitnessedCandidateIdentityReader(diagnostics), diagnostics);

    internal static WitnessedArtifactCandidate OpenForSoftwareVerification(string root,
        RecoveryCardStore syntheticStore, WitnessedToolingSource expectedTooling,
        WitnessedToolingSource observedTooling, IFixedFileIdentityReader reader,
        WitnessedNamespaceDiagnostics? diagnostics = null)
    {
        if (!syntheticStore.IsSyntheticTestStore || !IsSyntheticRoot(root))
            throw new GateS2Exception("unsafe_synthetic_root");
        return OpenCore(root, expectedTooling, observedTooling, reader, diagnostics);
    }

    private static bool IsSyntheticRoot(string root)
    {
        string full = Path.GetFullPath(root);
        string temp = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar)
            + Path.DirectorySeparatorChar;
        return full.StartsWith(temp, StringComparison.OrdinalIgnoreCase) &&
            Path.GetRelativePath(temp, full).Split(Path.DirectorySeparatorChar)[0]
                .StartsWith("wvac-s2-synthetic-", StringComparison.Ordinal);
    }

    private static WitnessedArtifactCandidate OpenCore(string root,
        WitnessedToolingSource expectedTooling, WitnessedToolingSource observedTooling,
        IFixedFileIdentityReader reader, WitnessedNamespaceDiagnostics? diagnostics)
    {
        ArgumentNullException.ThrowIfNull(reader);
        ArgumentNullException.ThrowIfNull(expectedTooling);
        ArgumentNullException.ThrowIfNull(observedTooling);
        RecoveryCard.RequireGitObjectId(expectedTooling.Commit);
        RecoveryCard.RequireGitObjectId(expectedTooling.Tree);
        if (expectedTooling != observedTooling) throw new GateS2Exception("candidate_tooling_binding_mismatch");
        if (!Path.IsPathFullyQualified(root)) throw new GateS2Exception("candidate_root_invalid");
        string fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        RequireRegularAncestors(fullRoot);
        List<IFixedFileIdentityLease> leases = [];
        diagnostics?.Mark(NamespaceObservationStage.CandidateOpen);
        try
        {
            // Hold each source/package namespace as well as every file. The manifest is an opaque
            // exact pinned file; no caller-defined manifest/profile/parser can admit other bytes.
            HashSet<string> directories = new(StringComparer.OrdinalIgnoreCase) { fullRoot };
            foreach (WitnessedCandidateFile file in WitnessedArtifactCandidateProfile.Files)
            {
                string path = ResolveInside(fullRoot, file.Path);
                string? parent = Path.GetDirectoryName(path);
                while (parent is not null && !string.Equals(parent, fullRoot, StringComparison.OrdinalIgnoreCase))
                {
                    directories.Add(parent);
                    parent = Path.GetDirectoryName(parent);
                }
            }
            foreach (string directory in directories.OrderBy(value => value, StringComparer.Ordinal))
            {
                RequireRegularAncestors(directory);
                string logical = "witnessed-candidate/dir/" +
                    (directory == fullRoot ? "root" : Path.GetRelativePath(fullRoot, directory).Replace('\\', '/'));
                bool package = string.Equals(directory, ResolveInside(fullRoot,
                    "driver/out/package/Release/Package"), StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(directory, ResolveInside(fullRoot,
                    "driver/out/package/Debug/Package"), StringComparison.OrdinalIgnoreCase);
                string? membership = package ? WindowsFixedFileIdentityReader.ComputeExactDirectoryMembershipSha256(
                    new[] { ("VirtualAudioCable.inf", false), ("wvac.cat", false), ("wvac.sys", false) }) : null;
                FixedBindingPath binding = new(logical, directory,
                    package ? FixedBindingPathKind.ExactDirectoryMembership : FixedBindingPathKind.Directory,
                    membership);
                OpenLease(reader, binding, leases);
            }
            foreach (WitnessedCandidateFile file in WitnessedArtifactCandidateProfile.Files)
            {
                FixedBindingPath binding = new("witnessed-candidate/file/" + file.Path,
                    ResolveInside(fullRoot, file.Path), FixedBindingPathKind.File);
                IFixedFileIdentityLease lease = OpenLease(reader, binding, leases);
                if (lease.Identity.Sha256 != file.Sha256 ||
                    (file.Bytes is long bytes && lease.Identity.Length != bytes))
                    throw new GateS2Exception("candidate_file_binding_mismatch");
            }
            WitnessedArtifactCandidate result = new(leases, expectedTooling);
            diagnostics?.Mark(NamespaceObservationStage.CandidateConfirm);
            result.RequireCurrent();
            return result;
        }
        catch
        {
            diagnostics?.Capture(leases);
            foreach (IFixedFileIdentityLease lease in leases.AsEnumerable().Reverse()) lease.Dispose();
            throw;
        }
    }

    private static IFixedFileIdentityLease OpenLease(IFixedFileIdentityReader reader,
        FixedBindingPath binding, List<IFixedFileIdentityLease> leases)
    {
        IFixedFileIdentityLease lease = reader.OpenVerified(binding);
        leases.Add(lease);
        FixedFileIdentity identity = lease.Identity;
        bool directory = binding.Kind != FixedBindingPathKind.File;
        if (identity.LogicalId != binding.LogicalId || identity.Kind != binding.Kind ||
            (identity.Attributes & (uint)FileAttributes.ReparsePoint) != 0 ||
            ((identity.Attributes & (uint)FileAttributes.Directory) != 0) != directory ||
            (binding.ExpectedMembershipSha256 is string membership && identity.Sha256 != membership))
            throw new GateS2Exception("candidate_identity_invalid");
        return lease;
    }

    private static string ResolveInside(string root, string relative)
    {
        string resolved = Path.GetFullPath(Path.Combine(root, relative));
        if (!resolved.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new GateS2Exception("candidate_path_escape");
        return resolved;
    }

    private static void RequireRegularAncestors(string path)
    {
        for (DirectoryInfo? item = new(path); item is not null; item = item.Parent)
        {
            if (!item.Exists || (item.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new GateS2Exception("candidate_directory_invalid");
        }
    }

    internal void RequireCurrent()
    {
        if (_disposed || _invalid) throw new GateS2Exception("candidate_custody_invalid");
        try
        {
            foreach (IFixedFileIdentityLease lease in _leases)
            {
                bool broken = lease.IsBreakRequested;
                if (broken || !lease.ConfirmCurrent())
                    throw new GateS2Exception("candidate_custody_invalid:" +
                        (broken ? "break:" : "confirmation:") + lease.Identity.LogicalId);
            }
        }
        catch
        {
            _invalid = true;
            throw;
        }
    }

    internal WitnessedToolingSource ToolingSource { get { RequireCurrent(); return _tooling; } }

    // Used only by the dedicated session that owns this candidate. No namespace re-acquisition.
    internal IReadOnlyList<IFixedFileIdentityLease> ProcessCustodyLeases => _leases.AsReadOnly();

    internal string BindingSha256
    {
        get
        {
            RequireCurrent();
            string binding = string.Join('\0', new[] {
                WitnessedArtifactCandidateProfile.DigestDomain, WitnessedArtifactCandidateProfile.Code,
                WitnessedArtifactCandidateProfile.DriverSourceCommit, WitnessedArtifactCandidateProfile.DriverSourceTree,
                WitnessedArtifactCandidateProfile.ManifestSha256, _tooling.Commit, _tooling.Tree,
            }.Concat(WitnessedArtifactCandidateProfile.Files.Select(file => $"{file.Path}:{file.Sha256}:{file.Bytes}")));
            return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(binding))).ToLowerInvariant();
        }
    }

    internal object PublicDetails => new
    {
        candidateProfile = WitnessedArtifactCandidateProfile.Code,
        driverSourceCommit = WitnessedArtifactCandidateProfile.DriverSourceCommit,
        driverSourceTree = WitnessedArtifactCandidateProfile.DriverSourceTree,
        artifactManifestSha256 = WitnessedArtifactCandidateProfile.ManifestSha256,
        toolingSourceCommit = _tooling.Commit, toolingSourceTree = _tooling.Tree,
        toolingBindingOnly = true, gitRemoteStateVerifiedByReader = false,
        bindingSha256 = BindingSha256, buildInputCount = 40, artifactCount = 6,
        unsignedCandidateOnly = true, liveAdmission = false,
    };

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        foreach (IFixedFileIdentityLease lease in _leases.AsEnumerable().Reverse()) lease.Dispose();
    }

    public override string ToString() => nameof(WitnessedArtifactCandidate);
}
