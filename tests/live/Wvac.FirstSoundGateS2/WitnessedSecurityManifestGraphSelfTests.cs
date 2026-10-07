using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;

namespace Wvac.FirstSoundGateS2;

internal static class WitnessedSecurityManifestGraphSelfTests
{
    private static readonly Version V1 = new(1, 0, 0, 0);
    internal static WitnessedSecurityManifestGraph.Reference CoreReference => Reference("mscorlib", new Version(4, 0, 0, 0));
    private static WitnessedSecurityManifestGraph.Reference Reference(string name, Version? version = null, string culture = "", string token = "", int flags = 0)
        => new(new(name, (version ?? V1).ToString(4), culture, token), flags);
    internal static byte[] Bytes(string name, Version? version = null, string culture = "", byte[]? key = null,
        WitnessedSecurityManifestGraph.Reference[]? references = null, bool publicKey = false, bool multiple = false)
    {
        var metadata = new MetadataBuilder(); Guid mvid = new(99, 0, 0, new byte[8]);
        metadata.AddModule(0, metadata.GetOrAddString(name + ".dll"), metadata.GetOrAddGuid(mvid), default, default);
        metadata.AddAssembly(metadata.GetOrAddString(name), version ?? V1, metadata.GetOrAddString(culture),
            metadata.GetOrAddBlob(key ?? []), publicKey ? AssemblyFlags.PublicKey : 0, AssemblyHashAlgorithm.None);
        foreach (var reference in references ?? [])
            metadata.AddAssemblyReference(metadata.GetOrAddString(reference.Identity.Name), Version.Parse(reference.Identity.Version),
                metadata.GetOrAddString(reference.Identity.Culture), metadata.GetOrAddBlob(Convert.FromHexString(reference.Identity.PublicKeyToken)),
                (AssemblyFlags)reference.Flags, default);
        if (multiple) metadata.AddAssemblyFile(metadata.GetOrAddString("extra.netmodule"), default, true);
        var pe = new ManagedPEBuilder(new PEHeaderBuilder(imageCharacteristics: Characteristics.ExecutableImage | Characteristics.Dll),
            new MetadataRootBuilder(metadata), new BlobBuilder(), deterministicIdProvider: _ => new BlobContentId(mvid, 1));
        var output = new BlobBuilder(); pe.Serialize(output); return output.ToArray();
    }
    internal static void Run(RecoveryCardStore store, string root)
    {
        foreach (byte[] bad in new[] { new byte[] { 1, 2 }, Bytes("../escape"), Bytes("valid", culture: "../escape"),
            Bytes("valid", multiple: true), Bytes("valid", key: [1]),
            Bytes("valid", references: [Reference("../escape")]),
            Bytes("valid", references: [Reference("duplicate"), Reference("duplicate")]),
            Bytes("valid", references: [Reference("duplicate"), Reference("DUPLICATE")]),
            Bytes("valid", references: Enumerable.Range(0, 257).Select(n => Reference("r" + n)).ToArray()) })
            Denied(() => WitnessedSecurityManifestGraph.Parse(bad));
        var keyed = WitnessedSecurityManifestGraph.Parse(Bytes("keyed", key: [1, 2, 3], publicKey: true));
        Require(keyed.Identity.PublicKeyToken == "cfdf4fa87937761d", "public_key_token_derivation_only");
        var fullReference = WitnessedSecurityManifestGraph.Parse(Bytes("ref", references: [Reference("keyed", token: "010203", flags: 1)]));
        Require(fullReference.References.Single().Identity == keyed.Identity && fullReference.References.Single().Flags == 0,
            "reference_full_key_and_token_are_distinct");
        foreach (string mode in new[] { "cycle", "missing", "version", "culture", "token", "ambiguous", "retargetable", "budget",
            "case", "case_ambiguous", "gac_exe", "gac_dll_exe" })
        {
            string project = WitnessedSecurityCustodySelfTests.Fixture(root, "manifest-" + mode);
            string windows = Path.Combine(project, "software-windows");
            string seed = Path.Combine(windows, "Microsoft.NET/assembly/GAC_MSIL", WitnessedSecurityCatalog.GacFamilies[0],
                "v4.0_1.0.0.0__fixture", WitnessedSecurityCatalog.GacFamilies[0] + ".dll");
            string framework = Path.Combine(windows, "Microsoft.NET/Framework64/v4.0.30319");
            var reference = Reference(mode is "case" or "case_ambiguous" ? "fixture.dependency" : "Fixture.Dependency", version: mode == "version" ? new Version(2, 0, 0, 0) : V1,
                culture: mode == "culture" ? "ja-JP" : "", token: mode == "token" ? "0123456789abcdef" : "",
                flags: mode == "retargetable" ? (int)AssemblyFlags.Retargetable : 0);
            var references = mode == "budget" ? Enumerable.Range(0, 129).Select(n => Reference("d" + n)).ToArray() : new[] { reference };
            System.IO.File.WriteAllBytes(seed, Bytes(WitnessedSecurityCatalog.GacFamilies[0], references: references));
            if (mode is not "missing" and not "gac_exe" and not "gac_dll_exe") System.IO.File.WriteAllBytes(Path.Combine(framework, "Fixture.Dependency.dll"), Bytes("Fixture.Dependency",
                references: mode == "cycle" ? [Reference(WitnessedSecurityCatalog.GacFamilies[0])] : [CoreReference]));
            if (mode is "ambiguous" or "case_ambiguous" or "gac_exe" or "gac_dll_exe")
            {
                string gacVersion = Path.Combine(windows, "Microsoft.NET/assembly/GAC_64/Fixture.Dependency/v4.0_1.0.0.0__fixture");
                Directory.CreateDirectory(gacVersion);
                var bytes = Bytes(mode == "case_ambiguous" ? "fixture.dependency" : "Fixture.Dependency", references: [CoreReference]);
                if (mode != "gac_exe") System.IO.File.WriteAllBytes(Path.Combine(gacVersion, "Fixture.Dependency.dll"), bytes);
                if (mode is "gac_exe" or "gac_dll_exe") System.IO.File.WriteAllBytes(Path.Combine(gacVersion, "Fixture.Dependency.exe"), bytes);
            }
            if (mode == "budget") for (int n = 0; n < 129; n++) System.IO.File.WriteAllBytes(Path.Combine(framework, "d" + n + ".dll"), Bytes("d" + n));
            var reader = new WitnessedSecurityCustodySelfTests.Reader();
            if (mode == "budget")
            {
                Denied(() => WitnessedSecurityCustodySession.ForSoftwareVerification(project, store, reader));
                Require(reader.Leases.All(x => x.Disposed), "manifest_budget_no_partial_success"); continue;
            }
            using var owner = WitnessedSecurityCustodySession.ForSoftwareVerification(project, store, reader);
            int count = reader.Leases.Count;
            using var borrow = owner.BorrowForRead(); var summary = borrow.Publish(); var graph = summary.ManifestGraph!;
            Require(graph.NodeCount >= 7 && graph.EdgeCount > 0 && !graph.BindingPolicyResolved &&
                !graph.ActualLoadedSelectionVerified && !graph.NativeImageEligibilityVerified && !graph.SourceBuildProvenanceVerified &&
                !summary.SourceBuildProvenanceVerified && summary.ProducerSourceSha256.Length == 64 && summary.BuilderSourceSha256.Length == 64,
                "manifest_limits_and_held_source_coobservation");
            Require(reader.Leases.Count == count && borrow.Publish().ManifestGraph!.Sha256 == graph.Sha256, "publish_never_extends_inputs");
            if (mode == "cycle") Require(graph.MissingCount == 0 && graph.AmbiguousCount == 0, "cycle_finishes_once");
            if (mode is "ambiguous" or "case_ambiguous" or "gac_dll_exe") Require(graph.AmbiguousCount == 1, "two_physical_candidates_" + mode);
            if (mode is "case" or "gac_exe") Require(graph.AmbiguousCount == 0 && graph.MissingCount == 0, "candidate_not_silently_missing_" + mode);
            if (mode is "missing" or "version" or "token") Require(graph.MissingCount == 1, "unresolved_identity_" + mode);
            if (mode is "culture" or "retargetable") Require(graph.UnsupportedCount == 1 && graph.MissingCount == 0, "unsupported_identity_" + mode);
        }
        string first = WitnessedSecurityCustodySelfTests.Fixture(root, "manifest-bytes-a");
        string second = WitnessedSecurityCustodySelfTests.Fixture(root, "manifest-bytes-b");
        string helper = Path.Combine(second, "out/security-readback-native/Release/Wvac.SecurityReadback.Native.dll");
        System.IO.File.WriteAllBytes(helper, [.. System.IO.File.ReadAllBytes(helper), 17]);
        using var a = WitnessedSecurityCustodySession.ForSoftwareVerification(first, store, new WitnessedSecurityCustodySelfTests.Reader());
        using var b = WitnessedSecurityCustodySession.ForSoftwareVerification(second, store, new WitnessedSecurityCustodySelfTests.Reader());
        using var ba = a.BorrowForRead(); using var bb = b.BorrowForRead();
        var ga = ba.Publish().ManifestGraph!; var gb = bb.Publish().ManifestGraph!;
        Require(ga.Helper.Identity == gb.Helper.Identity && ga.Helper.Mvid == gb.Helper.Mvid && ga.Sha256 != gb.Sha256,
            "same_name_mvid_different_held_bytes_not_same_graph");
    }
    private static void Require(bool value, string reason) { if (!value) throw new GateS2Exception(reason); }
    private static void Denied(Action action)
    { try { action(); } catch (Exception e) when (e is GateS2Exception or BadImageFormatException) { return; } throw new GateS2Exception("manifest_negative_accepted"); }
}
