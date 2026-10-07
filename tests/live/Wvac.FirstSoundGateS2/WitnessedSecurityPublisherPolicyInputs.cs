using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// Fixed CLR4 GAC candidate/resource accounting. Never evaluates policy or follows config references.
internal sealed class WitnessedSecurityPublisherPolicyInputs
{
    internal const int MaximumRequests = 256, MaximumCandidates = 64, MaximumVersions = 16;
    internal const int MaximumManifestBytes = 1024 * 1024;
    private const long MaximumTotalBytes = 32L * 1024 * 1024;
    internal IReadOnlyList<Request> Requests { get; }
    internal IReadOnlyList<Candidate> Candidates { get; }
    internal IReadOnlyList<string> UnobservedHostInputs { get; } = Array.AsReadOnly(new[] {
        "host_configuration_store", "appdomain_configuration_file_or_bytes",
        "appdomain_application_base_private_bin_path_and_load_context" });
    internal string Sha256 { get; }
    internal bool PublisherPolicyInputsAcquired => false; // This bounded scope is not all effective policy inputs.
    internal bool HostOverrideInputsAcquired => false;
    internal bool BindingPolicyResolved => false;
    internal bool ActualLoadedSelectionVerified => false;
    internal bool NativeImageEligibilityVerified => false;

    private WitnessedSecurityPublisherPolicyInputs(IEnumerable<Request> requests, IEnumerable<Candidate> candidates)
    {
        Requests = Array.AsReadOnly(requests.ToArray()); Candidates = Array.AsReadOnly(candidates.ToArray());
        Sha256 = WitnessedRecoveryCodec.Digest(new { domain = "WVAC_HELD_PUBLISHER_POLICY_INPUTS_V1",
            requests = Requests, candidates = Candidates, unobservedHostInputs = UnobservedHostInputs });
    }
    internal static WitnessedSecurityPublisherPolicyInputs Acquire(string windows, WitnessedSecurityManifestGraph graph,
        Func<string, IFixedFileContentLease> file, Action<string> holdNamespace, Action confirm)
    {
        var inputs = graph.PolicyAccountingInputs.DistinctBy(x => new { name = x.Identity.Name.ToLowerInvariant(),
            x.Identity.Version, x.Identity.Culture, x.Identity.PublicKeyToken, x.Flags })
            .OrderBy(x => x.Identity.Name, StringComparer.Ordinal).ThenBy(x => x.Identity.Version, StringComparer.Ordinal)
            .ThenBy(x => x.Identity.Culture, StringComparer.Ordinal).ThenBy(x => x.Identity.PublicKeyToken, StringComparer.Ordinal)
            .ThenBy(x => x.Flags).ToArray();
        if (inputs.Length > MaximumRequests) throw Rejected();
        List<Request> requests = []; Dictionary<string, Candidate> candidates = new(StringComparer.OrdinalIgnoreCase);
        long bytesRead = 0;
        FileSystemInfo? Entry(string parent, string name)
        {
            holdNamespace(parent); confirm();
            var entries = new DirectoryInfo(parent).EnumerateFileSystemInfos()
                .Where(x => x.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Take(2).ToArray();
            if (entries.Length > 1 || entries.Any(x => (x.Attributes & FileAttributes.ReparsePoint) != 0)) throw Rejected();
            confirm(); return entries.SingleOrDefault();
        }
        byte[] Read(IFixedFileContentLease lease, int maximum)
        {
            confirm(); var identity = lease.Identity;
            if (identity.Length is <= 0 || identity.Length > maximum || identity.Length > MaximumTotalBytes - bytesRead) throw Rejected();
            bytesRead += identity.Length;
            byte[] bytes = lease.ReadVerifiedFileBytes(maximum);
            try
            {
                if (bytes.LongLength != identity.Length || RecoveryCard.Sha256Hex(bytes) != identity.Sha256) throw Rejected();
                confirm(); return bytes;
            }
            catch { CryptographicOperations.ZeroMemory(bytes); throw; }
        }
        Candidate Inspect(string path)
        {
            path = Path.GetFullPath(path);
            if (candidates.TryGetValue(path, out var existing)) return existing;
            if (candidates.Count >= MaximumCandidates) throw Rejected();
            confirm(); var lease = file(path); confirm(); byte[]? manifestBytes = null, configBytes = null;
            try
            {
                manifestBytes = Read(lease, MaximumManifestBytes); var manifest = Parse(manifestBytes);
                // Only one validated leaf in this same held GAC version directory. No recursive/URL resolution.
                var configEntry = Entry(Path.GetDirectoryName(path)!, manifest.LinkedLeaf);
                if (configEntry is not FileInfo) throw Rejected();
                var configLease = file(configEntry.FullName); confirm();
                configBytes = Read(configLease, WitnessedSecurityLoaderInputs.MaximumFileBytes);
                byte[] linkedHash = Hash(configBytes, manifest.HashAlgorithm);
                try { if (Convert.ToHexStringLower(linkedHash) != manifest.LinkedHash) throw Rejected(); }
                finally { CryptographicOperations.ZeroMemory(linkedHash); }
                var config = WitnessedSecurityLoaderInputs.ParsePublisher(configBytes, configLease.Identity.LogicalId);
                Candidate candidate = new(lease.Identity.LogicalId, lease.Identity.Sha256, manifest.Identity,
                    manifest.Mvid, manifest.Machine, manifest.HashAlgorithm, manifest.LinkedHash,
                    DigestText(manifest.LinkedLeaf), manifest.ResourceNameCharacters, manifest.ResourceNameSha256, config);
                confirm(); candidates.Add(path, candidate); return candidate;
            }
            finally
            {
                if (manifestBytes is not null) CryptographicOperations.ZeroMemory(manifestBytes);
                if (configBytes is not null) CryptographicOperations.ZeroMemory(configBytes);
            }
        }
        foreach (var input in inputs)
        {
            var identity = input.Identity; var version = Version.Parse(identity.Version);
            string family = "policy." + version.Major + "." + version.Minor + "." + identity.Name;
            List<Candidate> matches = []; List<string> inspected = [];
            bool supported = input.Flags == 0 && identity.Culture == "" && identity.PublicKeyToken.Length == 16;
            if (supported)
            {
                foreach (string architecture in new[] { "GAC_MSIL", "GAC_64" })
                {
                    var familyEntry = Entry(Path.Combine(windows, "Microsoft.NET/assembly", architecture), family);
                    if (familyEntry is null) continue;
                    if (familyEntry is not DirectoryInfo) throw Rejected();
                    holdNamespace(familyEntry.FullName); confirm();
                    var versions = ((DirectoryInfo)familyEntry).EnumerateFileSystemInfos().Take(MaximumVersions + 1)
                        .OrderBy(x => x.Name, StringComparer.Ordinal).ToArray();
                    if (versions.Length > MaximumVersions) throw Rejected();
                    foreach (var directory in versions)
                    {
                        if (directory is not DirectoryInfo || (directory.Attributes & FileAttributes.ReparsePoint) != 0 ||
                            !directory.Name.StartsWith("v4.0_", StringComparison.Ordinal)) throw Rejected();
                        var entry = Entry(directory.FullName, family + ".dll");
                        if (entry is null) continue;
                        if (entry is not FileInfo) throw Rejected();
                        var candidate = Inspect(entry.FullName); inspected.Add(candidate.Id);
                        if (candidate.Identity.Name.Equals(family, StringComparison.OrdinalIgnoreCase) &&
                            candidate.Identity.Culture == "" && candidate.Identity.PublicKeyToken == identity.PublicKeyToken) matches.Add(candidate);
                    }
                }
            }
            requests.Add(new(input, family, Array.AsReadOnly(inspected.Distinct().Order(StringComparer.Ordinal).ToArray()),
                Array.AsReadOnly(matches.Select(x => x.Id).Distinct().Order(StringComparer.Ordinal).ToArray()),
                !supported ? "unsupported_or_not_strong_named" : matches.Count switch {
                    0 => "missing_in_held_scope", 1 => "one_family_identity_candidate", _ => "ambiguous_family_identity_candidates" }));
            confirm();
        }
        confirm(); return new(requests, candidates.Values.OrderBy(x => x.Id, StringComparer.Ordinal));
    }

    // Deliberately independent of the ordinary single-module parser. Only the one linked-config shape is supported.
    internal static Manifest Parse(byte[] bytes)
    {
        if (bytes.Length is 0 or > MaximumManifestBytes) throw Rejected();
        using var pe = new PEReader(new MemoryStream(bytes, writable: false));
        if (!pe.HasMetadata || pe.PEHeaders.CorHeader is not { } cor || cor.ManagedNativeHeaderDirectory.Size != 0) throw Rejected();
        var metadata = pe.GetMetadataReader();
        if (!metadata.IsAssembly || metadata.AssemblyFiles.Count != 1 || metadata.ManifestResources.Count != 1 ||
            metadata.AssemblyReferences.Count > 256) throw Rejected();
        var definition = metadata.GetAssemblyDefinition();
        if ((definition.Flags & ~(AssemblyFlags.PublicKey | AssemblyFlags.DisableJitCompileOptimizer | AssemblyFlags.EnableJitCompileTracking)) != 0)
            throw Rejected();
        var identity = WitnessedSecurityManifestGraph.Identity(metadata, definition.Name, definition.Version,
            definition.Culture, definition.PublicKey, definition.Flags);
        var mvid = metadata.GetGuid(metadata.GetModuleDefinition().Mvid); if (mvid == Guid.Empty) throw Rejected();
        var handle = metadata.AssemblyFiles.Single(); var linked = metadata.GetAssemblyFile(handle);
        string leaf = metadata.GetString(linked.Name);
        if (linked.ContainsMetadata || !Regex.IsMatch(leaf, "\\A[A-Za-z0-9][A-Za-z0-9._-]{0,120}\\.config\\z", RegexOptions.CultureInvariant) ||
            Regex.IsMatch(leaf.Split('.')[0], "\\A(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])\\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)) throw Rejected();
        var resource = metadata.GetManifestResource(metadata.ManifestResources.Single());
        if (resource.Implementation.Kind != HandleKind.AssemblyFile || resource.Implementation != (EntityHandle)handle ||
            resource.Offset != 0 || resource.Attributes != ManifestResourceAttributes.Public) throw Rejected();
        string resourceName = metadata.GetString(resource.Name);
        if (resourceName.Length is 0 or > 128 || resourceName.Any(char.IsControl)) throw Rejected();
        byte[] hash = metadata.GetBlobBytes(linked.HashValue);
        try
        {
            int expected = definition.HashAlgorithm switch { AssemblyHashAlgorithm.Sha1 => 20, AssemblyHashAlgorithm.Sha256 => 32,
                AssemblyHashAlgorithm.Sha384 => 48, AssemblyHashAlgorithm.Sha512 => 64, _ => throw Rejected() };
            if (hash.Length != expected) throw Rejected();
            return new(identity, mvid, (int)pe.PEHeaders.CoffHeader.Machine, (int)definition.HashAlgorithm,
                leaf, Convert.ToHexStringLower(hash), resourceName.Length, DigestText(resourceName));
        }
        finally { CryptographicOperations.ZeroMemory(hash); }
    }
    internal static byte[] Hash(byte[] bytes, int algorithm) => (AssemblyHashAlgorithm)algorithm switch {
        AssemblyHashAlgorithm.Sha1 => SHA1.HashData(bytes), AssemblyHashAlgorithm.Sha256 => SHA256.HashData(bytes),
        AssemblyHashAlgorithm.Sha384 => SHA384.HashData(bytes), AssemblyHashAlgorithm.Sha512 => SHA512.HashData(bytes), _ => throw Rejected() };
    private static string DigestText(string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        try { return RecoveryCard.Sha256Hex(bytes); } finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    private static GateS2Exception Rejected() => new("security_publisher_policy_inputs_rejected");
    public override string ToString() => nameof(WitnessedSecurityPublisherPolicyInputs);
    internal sealed record Manifest(WitnessedSecurityManifestGraph.AssemblyIdentity Identity, Guid Mvid, int Machine,
        int HashAlgorithm, string LinkedLeaf, string LinkedHash, int ResourceNameCharacters, string ResourceNameSha256);
    internal sealed record Candidate(string Id, string FileSha256, WitnessedSecurityManifestGraph.AssemblyIdentity Identity,
        Guid Mvid, int Machine, int HashAlgorithm, string LinkedHash, string LinkedLeafSha256,
        int ResourceNameCharacters, string ResourceNameSha256, WitnessedSecurityLoaderInputs.Document Config);
    internal sealed record Request(WitnessedSecurityManifestGraph.Reference Input, string Family,
        IReadOnlyList<string> InspectedCandidates, IReadOnlyList<string> FamilyIdentityCandidates, string Status);
}
