using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Runtime.Loader;
using System.Security.Cryptography;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// Loaded metadata / held file association only. MVID is not an executable image attestation.
internal sealed record WitnessedModuleDescriptor(string Role, string Path, string AssemblyName,
    Guid Mvid, bool Dynamic, bool DefaultContext, bool Collectible, int ModuleCount, bool EntryAssembly);

internal sealed class WitnessedModuleAssociation
{
    internal static IReadOnlyList<string> Roles { get; } = Array.AsReadOnly(new[] {
        "s2", "live_audio_in_process", "proof_operator", "protected_receipts" });
    private static readonly string[] Names = ["Wvac.FirstSoundGateS2", "Wvac.LiveAudio", "Wvac.ProofOperator", "Wvac.ProtectedReceipts"];
    private readonly Assembly[]? _assemblies;
    private readonly WitnessedModuleDescriptor[] _descriptors;
    private readonly string _output;
    internal IReadOnlyList<FixedBindingPath> Paths { get; }
    internal IReadOnlyList<WitnessedModuleDescriptor> Descriptors => Array.AsReadOnly(_descriptors);
    private WitnessedModuleAssociation(string root, Assembly[]? assemblies, WitnessedModuleDescriptor[] descriptors, bool software)
    {
        _output = Output(root); _assemblies = assemblies; _descriptors = descriptors.ToArray();
        Validate(_output, _descriptors);
        string membership = software
            ? WindowsFixedFileIdentityReader.ComputeExactDirectoryMembershipSha256(Names.Select(name => (name + ".dll", false)))
            : WindowsFixedFileIdentityReader.ReadWitnessedNamespaceSha256(_output);
        Paths = Array.AsReadOnly(new[] { new FixedBindingPath("witnessed/modules/namespace", _output,
            FixedBindingPathKind.ExactDirectoryMembership, membership) }.Concat(_descriptors.Select(d =>
                new FixedBindingPath("witnessed/modules/" + d.Role, d.Path, FixedBindingPathKind.File))).ToArray());
    }
    internal static string Output(string root) => Path.GetFullPath(Path.Combine(root,
        "tests/live/Wvac.FirstSoundGateS2/bin/Release/net10.0-windows10.0.26100.0/win-x64"));
    private static Assembly[] CurrentAssemblies() => [typeof(WitnessedProcessSession).Assembly,
        typeof(Wvac.LiveAudio.WitnessedOwnershipReader).Assembly, typeof(IFixedFileIdentityReader).Assembly,
        WitnessedProductModuleSource.ProtectedReceipts];
    private static WitnessedModuleDescriptor Describe(Assembly assembly, int index) => new(Roles[index],
        assembly.Location, assembly.GetName().Name ?? "", assembly.ManifestModule.ModuleVersionId,
        assembly.IsDynamic, ReferenceEquals(AssemblyLoadContext.GetLoadContext(assembly), AssemblyLoadContext.Default),
        assembly.IsCollectible, assembly.GetModules().Length, ReferenceEquals(assembly, Assembly.GetEntryAssembly()));
    internal static WitnessedModuleAssociation Current(string root)
    {
        var assemblies = CurrentAssemblies();
        return new(root, assemblies, assemblies.Select(Describe).ToArray(), false);
    }
    internal static WitnessedModuleAssociation ForSoftwareVerification(string root, RecoveryCardStore store,
        IReadOnlyList<WitnessedModuleDescriptor>? descriptors = null)
    {
        WitnessedProcessCatalog.RequireSoftwareRoot(root, store);
        return new(root, null, (descriptors ?? SoftwareDescriptors(root)).ToArray(), true);
    }
    internal static WitnessedModuleDescriptor[] SoftwareDescriptors(string root) => Names.Select((name, index) =>
        new WitnessedModuleDescriptor(Roles[index], Path.Combine(Output(root), name + ".dll"), name,
            new Guid(index + 1, 0, 0, new byte[8]), false, true, false, 1, index == 0)).ToArray();
    private static void Validate(string output, IReadOnlyList<WitnessedModuleDescriptor> descriptors)
    {
        if (descriptors.Count != 4 || descriptors.Select(d => d.Role).Distinct(StringComparer.Ordinal).Count() != 4)
            throw new GateS2Exception("witnessed_module_roles_invalid");
        for (int i = 0; i < Roles.Count; i++)
        {
            var d = descriptors.SingleOrDefault(d => d.Role == Roles[i]);
            if (d is null || d.AssemblyName != Names[i] || d.Mvid == Guid.Empty || d.Dynamic ||
                !d.DefaultContext || d.Collectible || d.ModuleCount != 1 || d.EntryAssembly != (i == 0) ||
                d.Path != Path.Combine(output, Names[i] + ".dll"))
                throw new GateS2Exception("witnessed_module_loaded_metadata_invalid");
        }
    }
    internal void RequireLoadedCurrent()
    {
        Validate(_output, _descriptors);
        if (_assemblies is null) return; // Only constructible through the synthetic store gate.
        var current = CurrentAssemblies();
        for (int i = 0; i < current.Length; i++)
            if (!ReferenceEquals(current[i], _assemblies[i]) || Describe(current[i], i) != _descriptors[i])
                throw new GateS2Exception("witnessed_module_loaded_metadata_changed");
    }
    internal void RequireHeldMetadata(IReadOnlyList<IFixedFileIdentityLease> leases, Action requireCustody)
    {
        RequireLoadedCurrent(); requireCustody();
        foreach (var d in _descriptors)
        {
            var lease = leases.Single(x => x.Identity.LogicalId == "witnessed/modules/" + d.Role);
            if (lease is not IFixedFileContentLease file) throw new GateS2Exception("witnessed_module_content_unavailable");
            byte[] bytes = file.ReadVerifiedFileBytes(32 * 1024 * 1024);
            try
            {
                if (bytes.LongLength != lease.Identity.Length || RecoveryCard.Sha256Hex(bytes) != lease.Identity.Sha256)
                    throw new GateS2Exception("witnessed_module_held_hash_mismatch");
                RequirePeMetadata(bytes, d);
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
            requireCustody(); RequireLoadedCurrent();
        }
    }
    internal static void RequirePeMetadata(byte[] bytes, WitnessedModuleDescriptor descriptor)
    {
        try
        {
            using var stream = new MemoryStream(bytes, writable: false);
            using var pe = new PEReader(stream);
            if (!pe.HasMetadata) throw new BadImageFormatException();
            var metadata = pe.GetMetadataReader();
            if (!metadata.IsAssembly || metadata.GetTableRowCount(System.Reflection.Metadata.Ecma335.TableIndex.Module) != 1 ||
                metadata.AssemblyFiles.Any(handle => metadata.GetAssemblyFile(handle).ContainsMetadata))
                throw new BadImageFormatException();
            var module = metadata.GetModuleDefinition();
            var assembly = metadata.GetAssemblyDefinition();
            if (metadata.GetString(assembly.Name) != descriptor.AssemblyName || module.Mvid.IsNil ||
                metadata.GetGuid(module.Mvid) == Guid.Empty || metadata.GetGuid(module.Mvid) != descriptor.Mvid)
                throw new BadImageFormatException();
        }
        catch (Exception ex) when (ex is BadImageFormatException or IOException or InvalidOperationException or ArgumentException)
        { throw new GateS2Exception("witnessed_module_pe_metadata_invalid"); }
    }
}
