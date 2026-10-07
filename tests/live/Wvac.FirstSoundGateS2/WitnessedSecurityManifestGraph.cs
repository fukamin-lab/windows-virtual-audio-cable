using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// A graph of held manifest candidates, never a simulation of Fusion or an executable resolver.
internal sealed class WitnessedSecurityManifestGraph
{
    internal const int MaximumFileBytes = 32 * 1024 * 1024;
    private const long MaximumTotalBytes = 256L * 1024 * 1024;
    private readonly IReadOnlyList<Node> _nodes;
    private readonly IReadOnlyList<Edge> _edges;
    internal string Sha256 { get; }
    internal int NodeCount => _nodes.Count;
    internal int EdgeCount => _edges.Count;
    internal int MissingCount => _edges.Count(x => x.Status == "missing_in_held_scope");
    internal int AmbiguousCount => _edges.Count(x => x.Candidates.Count > 1);
    internal int UnsupportedCount => _edges.Count(x => x.Status == "unsupported_reference_semantics");
    internal Node Helper => _nodes.Single(x => x.Role == "helper");
    internal bool BindingPolicyResolved => false;
    internal bool ActualLoadedSelectionVerified => false;
    internal bool NativeImageEligibilityVerified => false;
    internal bool SourceBuildProvenanceVerified => false;
    // All inspected definitions/references, not CLR-selected identities. Freeze before policy accounting.
    internal IReadOnlyList<Reference> PolicyAccountingInputs => Array.AsReadOnly(_nodes
        .Select(x => new Reference(x.Identity, 0)).Concat(_nodes.SelectMany(x => x.References)).ToArray());

    private WitnessedSecurityManifestGraph(IEnumerable<Node> nodes, IEnumerable<Edge> edges)
    {
        _nodes = Array.AsReadOnly(nodes.ToArray()); _edges = Array.AsReadOnly(edges.ToArray());
        Sha256 = WitnessedRecoveryCodec.Digest(new { domain = "WVAC_HELD_MANIFEST_CANDIDATES_V1", nodes = _nodes, edges = _edges });
    }

    internal static WitnessedSecurityManifestGraph Acquire(string windows, IReadOnlyList<(string Path, string Role)> roots,
        Func<string, IFixedFileContentLease> file, Action<string> holdNamespace, Action confirm)
    {
        Dictionary<string, Node> nodes = new(StringComparer.OrdinalIgnoreCase);
        List<Edge> edges = []; Queue<Node> pending = new(); HashSet<string> expanded = new(StringComparer.Ordinal);
        long bytesRead = 0;
        Node Inspect(string path, string role = "candidate")
        {
            path = Path.GetFullPath(path);
            if (nodes.TryGetValue(path, out var prior)) return prior;
            if (nodes.Count >= 128) throw Rejected();
            confirm(); var lease = file(path); confirm();
            long length = lease.Identity.Length;
            int maximum = role == "helper" ? 1024 * 1024 : MaximumFileBytes;
            if (length <= 0 || length > maximum || length > MaximumTotalBytes - bytesRead) throw Rejected();
            bytesRead += length;
            byte[]? bytes = null;
            try
            {
                bytes = lease.ReadVerifiedFileBytes(maximum);
                if (bytes.LongLength != length || RecoveryCard.Sha256Hex(bytes) != lease.Identity.Sha256) throw Rejected();
                var manifest = Parse(bytes);
                Node node = new(lease.Identity.LogicalId, role, lease.Identity.Sha256, manifest.Identity,
                    manifest.Mvid, manifest.Machine, manifest.References);
                confirm(); nodes.Add(path, node); return node;
            }
            finally { if (bytes is not null) CryptographicOperations.ZeroMemory(bytes); }
        }
        foreach (var root in roots)
        {
            var seed = Inspect(root.Path, root.Role);
            if (!seed.Identity.Name.Equals(Path.GetFileNameWithoutExtension(root.Path), StringComparison.OrdinalIgnoreCase)) throw Rejected();
            pending.Enqueue(seed);
        }
        string framework = Path.Combine(windows, "Microsoft.NET/Framework64/v4.0.30319");
        string gac = Path.Combine(windows, "Microsoft.NET/assembly");
        holdNamespace(framework);
        FileSystemInfo? Entry(string parentPath, string name)
        {
            holdNamespace(parentPath); confirm();
            // Enumerate under retained membership; Exists() would turn access errors into false absence.
            var entries = new DirectoryInfo(parentPath).EnumerateFileSystemInfos()
                .Where(x => x.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Take(2).ToArray();
            if (entries.Length > 1 || entries.Any(x => (x.Attributes & FileAttributes.ReparsePoint) != 0)) throw Rejected();
            confirm(); return entries.SingleOrDefault();
        }
        void CandidateFile(string parentPath, string name, Action<string> add)
        {
            var entry = Entry(parentPath, name);
            if (entry is null) return;
            if (entry is not FileInfo) throw Rejected();
            add(entry.FullName);
        }
        while (pending.TryDequeue(out var parent))
        {
            if (!expanded.Add(parent.Id)) continue;
            foreach (var reference in parent.References)
            {
                if (edges.Count >= 2048) throw Rejected();
                List<Node> matches = [];
                // Unsupported reference semantics are recorded, never turned into a path/selection.
                if (reference.Flags == 0 && reference.Identity.Culture == "")
                {
                    foreach (string extension in new[] { ".dll", ".exe" })
                    {
                        CandidateFile(framework, reference.Identity.Name + extension, AddCandidate);
                    }
                    foreach (string architecture in new[] { "GAC_MSIL", "GAC_64" })
                    {
                        var familyEntry = Entry(Path.Combine(gac, architecture), reference.Identity.Name);
                        if (familyEntry is null) continue;
                        if (familyEntry is not DirectoryInfo) throw Rejected();
                        string family = familyEntry.FullName;
                        holdNamespace(family); confirm();
                        var versions = new DirectoryInfo(family).GetFileSystemInfos().Take(17).OrderBy(x => x.Name, StringComparer.Ordinal).ToArray();
                        if (versions.Length > 16) throw Rejected();
                        foreach (var version in versions)
                        {
                            if (version is not DirectoryInfo || (version.Attributes & FileAttributes.ReparsePoint) != 0 ||
                                !version.Name.StartsWith("v4.0_", StringComparison.Ordinal)) throw Rejected();
                            holdNamespace(version.FullName); confirm();
                            foreach (string extension in new[] { ".dll", ".exe" })
                                CandidateFile(version.FullName, reference.Identity.Name + extension, AddCandidate);
                        }
                    }
                }
                var candidates = Array.AsReadOnly(matches.DistinctBy(x => x.Id).OrderBy(x => x.Id, StringComparer.Ordinal).Select(x => x.Id).ToArray());
                edges.Add(new(parent.Id, reference, candidates, reference.Flags != 0 || reference.Identity.Culture != ""
                    ? "unsupported_reference_semantics" : candidates.Count switch { 0 => "missing_in_held_scope", 1 => "one_exact_candidate", _ => "ambiguous" }));
                confirm();
                void AddCandidate(string path)
                {
                    var node = Inspect(path);
                    if (!SameIdentity(node.Identity, reference.Identity)) return;
                    matches.Add(node); pending.Enqueue(node);
                }
            }
        }
        confirm(); return new(nodes.Values.OrderBy(x => x.Id, StringComparer.Ordinal), edges);
    }

    internal static Manifest Parse(byte[] bytes)
    {
        if (bytes.Length is 0 or > MaximumFileBytes) throw Rejected();
        using var pe = new PEReader(new MemoryStream(bytes, writable: false));
        if (!pe.HasMetadata || pe.PEHeaders.CorHeader is not { } cor || cor.ManagedNativeHeaderDirectory.Size != 0) throw Rejected();
        var metadata = pe.GetMetadataReader();
        if (!metadata.IsAssembly || metadata.AssemblyFiles.Any() || metadata.AssemblyReferences.Count > 256) throw Rejected();
        var definition = metadata.GetAssemblyDefinition();
        if ((definition.Flags & ~(AssemblyFlags.PublicKey | AssemblyFlags.DisableJitCompileOptimizer | AssemblyFlags.EnableJitCompileTracking)) != 0) throw Rejected();
        var identity = Identity(metadata, definition.Name, definition.Version, definition.Culture, definition.PublicKey, definition.Flags);
        var mvid = metadata.GetGuid(metadata.GetModuleDefinition().Mvid); if (mvid == Guid.Empty) throw Rejected();
        List<Reference> references = [];
        foreach (var handle in metadata.AssemblyReferences)
        {
            var reference = metadata.GetAssemblyReference(handle);
            var target = Identity(metadata, reference.Name, reference.Version, reference.Culture, reference.PublicKeyOrToken, reference.Flags);
            references.Add(new(target, (int)(reference.Flags & ~AssemblyFlags.PublicKey)));
        }
        if (references.Select(x => new { name = x.Identity.Name.ToLowerInvariant(), x.Identity.Version,
            x.Identity.Culture, x.Identity.PublicKeyToken, x.Flags }).Distinct().Count() != references.Count) throw Rejected();
        return new(identity, mvid, (int)pe.PEHeaders.CoffHeader.Machine, Array.AsReadOnly(references.ToArray()));
    }
    // Preserve manifest spelling, but assembly simple-name binding is case-insensitive.
    internal static bool SameIdentity(AssemblyIdentity left, AssemblyIdentity right) =>
        left.Name.Equals(right.Name, StringComparison.OrdinalIgnoreCase) && left.Version == right.Version &&
        left.Culture.Equals(right.Culture, StringComparison.OrdinalIgnoreCase) && left.PublicKeyToken == right.PublicKeyToken;
    internal static AssemblyIdentity Identity(MetadataReader metadata, StringHandle nameHandle, Version version,
        StringHandle cultureHandle, BlobHandle keyHandle, AssemblyFlags flags)
    {
        string name = metadata.GetString(nameHandle), culture = metadata.GetString(cultureHandle);
        if (!Regex.IsMatch(name, "\\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\\z", RegexOptions.CultureInvariant) || name is "." or ".." ||
            culture.Length > 64 || (culture != "" && !Regex.IsMatch(culture, "\\A[A-Za-z0-9-]+\\z", RegexOptions.CultureInvariant)) ||
            version.Build < 0 || version.Revision < 0) throw Rejected();
        byte[] key = metadata.GetBlobBytes(keyHandle);
        try
        {
            if (key.Length > 4096 || ((flags & AssemblyFlags.PublicKey) == 0 && key.Length is not 0 and not 8) ||
                ((flags & AssemblyFlags.PublicKey) != 0 && key.Length == 0)) throw Rejected();
            byte[] token = (flags & AssemblyFlags.PublicKey) == 0 ? key : SHA1.HashData(key)[^8..].Reverse().ToArray();
            try { return new(name, version.ToString(4), culture.ToLowerInvariant(), Convert.ToHexStringLower(token)); }
            finally { if (!ReferenceEquals(token, key)) CryptographicOperations.ZeroMemory(token); }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
    private static GateS2Exception Rejected() => new("security_manifest_graph_rejected");
    internal sealed record AssemblyIdentity(string Name, string Version, string Culture, string PublicKeyToken);
    internal sealed record Reference(AssemblyIdentity Identity, int Flags);
    internal sealed record Manifest(AssemblyIdentity Identity, Guid Mvid, int Machine, IReadOnlyList<Reference> References);
    internal sealed record Node(string Id, string Role, string FileSha256, AssemblyIdentity Identity, Guid Mvid, int Machine, IReadOnlyList<Reference> References);
    internal sealed record Edge(string ParentId, Reference Reference, IReadOnlyList<string> Candidates, string Status);
}
