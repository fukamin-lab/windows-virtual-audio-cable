using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

internal static class WitnessedModuleAssociationSelfTests
{
    internal static byte[] SecurityHelperBytes(string mode = "ok") => Bytes(
        mode == "helper_name" ? "OtherAssembly" : "Wvac.SecurityReadback.Native",
        mode == "helper_empty_mvid" ? Guid.Empty : new Guid(77, 0, 0, new byte[8]),
        assembly: mode != "helper_netmodule", multiple: mode == "helper_multiple");
    internal static byte[] BytesForRole(string role, string mode = "ok")
    {
        var d = WitnessedModuleAssociation.SoftwareDescriptors(Path.GetTempPath()).Single(x => x.Role == role);
        return Bytes(mode == "module_name" ? "OtherAssembly" : d.AssemblyName,
            mode == "module_mvid" ? Guid.NewGuid() : mode == "module_empty_mvid" ? Guid.Empty : d.Mvid,
            mode != "module_netmodule", mode == "module_multiple");
    }
    private static byte[] Bytes(string name, Guid mvid, bool assembly = true, bool multiple = false)
    {
        var metadata = new MetadataBuilder();
        metadata.AddModule(0, metadata.GetOrAddString(name + ".dll"), metadata.GetOrAddGuid(mvid), default, default);
        if (assembly) metadata.AddAssembly(metadata.GetOrAddString(name), new Version(1, 0), default, default,
            (AssemblyFlags)0, AssemblyHashAlgorithm.None);
        if (multiple) metadata.AddAssemblyFile(metadata.GetOrAddString("extra.netmodule"), default, true);
        var pe = new ManagedPEBuilder(new PEHeaderBuilder(imageCharacteristics: Characteristics.ExecutableImage | Characteristics.Dll),
            new MetadataRootBuilder(metadata), new BlobBuilder(), deterministicIdProvider: _ => new BlobContentId(mvid, 1));
        var output = new BlobBuilder(); pe.Serialize(output); return output.ToArray();
    }
    internal static bool Run(RecoveryCardStore store, string root)
    {
        string fixture = Path.Combine(root, "candidate-profile");
        var good = WitnessedModuleAssociation.SoftwareDescriptors(fixture);
        foreach (var change in new Func<WitnessedModuleDescriptor, WitnessedModuleDescriptor>[] {
            d => d with { Dynamic = true }, d => d with { DefaultContext = false }, d => d with { Collectible = true },
            d => d with { ModuleCount = 2 }, d => d with { EntryAssembly = false }, d => d with { Path = "" },
            d => d with { Path = Path.Combine(fixture, "foreign.dll") }, d => d with { Mvid = Guid.Empty },
            d => d with { AssemblyName = "OtherAssembly" }, d => d with { Role = "unknown" } })
            Denied(() => WitnessedModuleAssociation.ForSoftwareVerification(fixture, store, [change(good[0]), .. good[1..]]));
        Denied(() => WitnessedModuleAssociation.ForSoftwareVerification(fixture, store, good[..3]));
        Denied(() => WitnessedModuleAssociation.ForSoftwareVerification(fixture, store, [good[0], good[0], .. good[2..]]));
        foreach (string fault in new[] { "module_mvid", "module_name", "module_empty_mvid", "module_netmodule",
            "module_multiple", "module_pe", "module_hash", "module_unavailable" })
        {
            var candidate = new WitnessedProcessSessionSelfTests.Reader();
            var process = new WitnessedProcessSessionSelfTests.Reader(fault);
            Denied(() => Prepare(candidate, process));
            Check(candidate.Leases.Concat(process.Leases).All(x => x.Disposed), "module_failed_prepare_cleanup_" + fault);
        }
        var firstReader = new WitnessedProcessSessionSelfTests.Reader();
        using var first = Prepare(new(), firstReader);
        var secondReader = new WitnessedProcessSessionSelfTests.Reader { ExtraModuleByte = true };
        using var second = Prepare(new(), secondReader);
        Check(first.PinSetSha256 != second.PinSetSha256, "same_name_mvid_different_bytes_different_binding");
        var details = System.Text.Json.JsonSerializer.SerializeToElement(first.PublicDetails);
        Check(details.GetProperty("moduleCount").GetInt32() == 4 &&
            !details.GetProperty("loadedImageBytesVerified").GetBoolean() &&
            !details.GetProperty("sourceBuildProvenanceVerified").GetBoolean() &&
            !details.GetProperty("signatureVerified").GetBoolean() && !details.GetProperty("liveAdmission").GetBoolean(),
            "module_association_claims_limited");
        Denied(() => first.BorrowForOwnership(native: true));
        var lostCandidate = new WitnessedProcessSessionSelfTests.Reader();
        var lostProcess = new WitnessedProcessSessionSelfTests.Reader();
        lostProcess.OnContentRead = lostProcess.Break;
        Denied(() => Prepare(lostCandidate, lostProcess));
        Check(lostCandidate.Leases.Concat(lostProcess.Leases).All(x => x.Disposed), "module_read_break_cleanup");
        return true;

        WitnessedProcessSession Prepare(WitnessedProcessSessionSelfTests.Reader candidate,
            WitnessedProcessSessionSelfTests.Reader process) => WitnessedProcessSession.PrepareForSoftwareVerification(
                fixture, store, new(SelfTests.SourceCommit, SelfTests.SourceTree), candidate, process,
                new WitnessedProcessSessionSelfTests.Runner());
    }
    private static void Denied(Action action)
    {
        try { action(); } catch (GateS2Exception) { return; }
        throw new GateS2Exception("module_negative_case_accepted");
    }
    private static void Check(bool value, string code) { if (!value) throw new GateS2Exception(code); }
}
