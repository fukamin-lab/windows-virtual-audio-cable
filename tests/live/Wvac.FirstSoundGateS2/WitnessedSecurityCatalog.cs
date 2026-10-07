using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// Fixed partial input custody, not a complete CLR/GAC/provider closure or an executable resolver.
internal static class WitnessedSecurityCatalog
{
    internal static IReadOnlyList<string> GacFamilies { get; } = Array.AsReadOnly(new[] {
        "System.Management.Automation", "Microsoft.PowerShell.ConsoleHost",
        "Microsoft.PowerShell.Commands.Utility", "Microsoft.Management.Infrastructure.CimCmdlets",
        "Microsoft.Management.Infrastructure" });
    internal static IReadOnlyList<string> Unresolved { get; } = Array.AsReadOnly(new[] {
        "transitive_clr_gac_policy_and_native_image_resolution",
        "mi_bcd_native_loader_and_external_os_provider_boundary",
        "actual_child_loaded_helper_and_source_build_association",
        "independent_job_invocation_stop_and_native_origin_issuer" });

    internal sealed record Acquisition(WitnessedSecurityManifestGraph Graph, WitnessedSecurityPublisherPolicyInputs PublisherPolicy);
    internal static Acquisition Acquire(string root, string windows, Action<FixedBindingPath> hold,
        Func<string, IFixedFileContentLease> heldFile, Action confirm)
    {
        HashSet<string> namespaces = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> heldFiles = new(StringComparer.OrdinalIgnoreCase);
        List<(string Path, string Role)> managedRoots = [];
        int files = 0, directories = 0;
        void Namespace(string path)
        {
            path = Path.GetFullPath(path);
            if (!namespaces.Add(path)) return;
            if (++directories > 128) throw Rejected();
            hold(new("security/namespace/" + directories.ToString("D4"), path,
                FixedBindingPathKind.ExactDirectoryMembership, NamespaceSha256(path)));
            confirm();
        }
        void File(string path)
        {
            path = Path.GetFullPath(path);
            Namespace(Path.GetDirectoryName(path)!);
            if (!heldFiles.Add(path)) return;
            if (++files > 512) throw Rejected();
            hold(new("security/file/" + files.ToString("D4"), path, FixedBindingPathKind.File));
            confirm();
        }
        void Tree(string path)
        {
            Namespace(path); // Selection/enumeration happens under this same retained namespace.
            var entries = new DirectoryInfo(path).GetFileSystemInfos().OrderBy(x => x.Name, StringComparer.Ordinal).ToArray();
            if (entries.Count(x => x is FileInfo) > 512 - files ||
                entries.Count(x => x is DirectoryInfo) > 128 - directories) throw Rejected();
            foreach (var entry in entries)
            {
                if ((entry.Attributes & FileAttributes.ReparsePoint) != 0) throw Rejected();
                if (entry is DirectoryInfo) Tree(entry.FullName);
                else if (entry is FileInfo) File(entry.FullName);
                else throw Rejected();
            }
            confirm();
        }
        foreach (var relative in SecurityGetterSourceContract.ProjectFiles)
            File(Path.Combine(root, relative));
        foreach (var relative in new[] { "tools/security-readback/SecurityReadbackNative.cs", "tools/Build-WvacSecurityReadbackNative.ps1" })
            File(Path.Combine(root, relative));
        foreach (var relative in SecurityGetterSourceContract.WindowsFiles)
            File(Path.Combine(windows, relative));
        File(Path.Combine(windows, "System32/mi.dll"));
        File(Path.Combine(windows, "Microsoft.NET/Framework64/v4.0.30319/Config/machine.config"));
        string gac = Path.Combine(windows, "Microsoft.NET/assembly"); Namespace(gac);
        var gacRoots = new[] { Path.Combine(gac, "GAC_MSIL"), Path.Combine(gac, "GAC_64") };
        foreach (var gacRoot in gacRoots) Namespace(gacRoot);
        foreach (var family in GacFamilies)
        {
            confirm();
            var candidates = gacRoots.Select(path => Path.Combine(path, family)).Where(Directory.Exists).ToArray();
            if (candidates.Length != 1) throw Rejected(); // Never choose newest or an alternate architecture.
            Namespace(candidates[0]);
            var versions = new DirectoryInfo(candidates[0]).GetFileSystemInfos();
            if (versions.Length != 1 || versions[0] is not DirectoryInfo version ||
                !version.Name.StartsWith("v4.0_", StringComparison.Ordinal) ||
                (version.Attributes & FileAttributes.ReparsePoint) != 0) throw Rejected();
            Tree(version.FullName);
            string managed = Path.Combine(version.FullName, family + ".dll");
            if (!System.IO.File.Exists(managed)) throw Rejected();
            managedRoots.Add((managed, "gac_seed"));
        }
        // Hold the cache selection namespace only. Truncated family names/NI bytes are not associated.
        string assembly = Path.Combine(windows, "assembly"); Namespace(assembly);
        string nativeImages = Path.Combine(assembly, "NativeImages_v4.0.30319_64");
        if (System.IO.File.Exists(nativeImages)) throw Rejected();
        if (Directory.Exists(nativeImages)) Namespace(nativeImages);
        managedRoots.Add((Path.Combine(windows, "Microsoft.NET/Framework64/v4.0.30319/mscorlib.dll"), "framework_seed"));
        managedRoots.Add((Path.Combine(root, SecurityGetterSourceContract.ProjectFiles[2]), "helper"));
        var graph = WitnessedSecurityManifestGraph.Acquire(windows, managedRoots,
            path => { File(path); return heldFile(path); }, Namespace, confirm);
        var publisher = WitnessedSecurityPublisherPolicyInputs.Acquire(windows, graph,
            path => { File(path); return heldFile(path); }, Namespace, confirm);
        confirm();
        return new(graph, publisher);
    }
    internal static string NamespaceSha256(string path)
    {
        var directory = new DirectoryInfo(path);
        if ((directory.Attributes & FileAttributes.ReparsePoint) != 0) throw Rejected();
        // System32/GAC roots exceed the legacy 512-name codec. This domain is security-input-only.
        var entries = directory.EnumerateFileSystemInfos().Take(8193).ToArray();
        if (entries.Length > 8192 || entries.Any(x =>
            (x.Attributes & FileAttributes.ReparsePoint) != 0 || x is not FileInfo and not DirectoryInfo ||
            x.Name.Length is 0 or > 255 || x.Name is "." or ".." || x.Name.Any(char.IsControl) ||
            x.Name.IndexOfAny(['/', '\\', ':', '<', '>', '"', '|', '?', '*']) >= 0 ||
            x.Name.EndsWith(' ') || x.Name.EndsWith('.')) ||
            entries.Select(x => x.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() != entries.Length) throw Rejected();
        return WitnessedRecoveryCodec.Digest(new { domain = "WVAC_SECURITY_INPUT_NAMESPACE_V1",
            entries = entries.OrderBy(x => x.Name, StringComparer.Ordinal)
                .Select(x => new { name = x.Name, directory = x is DirectoryInfo }).ToArray() });
    }
    private static GateS2Exception Rejected() => new("security_custody_catalog_rejected");
}
