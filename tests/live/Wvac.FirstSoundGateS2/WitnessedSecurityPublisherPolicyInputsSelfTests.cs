using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text;
using System.Text.Json;

namespace Wvac.FirstSoundGateS2;

internal static class WitnessedSecurityPublisherPolicyInputsSelfTests
{
    private const string Xml = "<configuration><runtime><assemblyBinding xmlns='urn:schemas-microsoft-com:asm.v1'>" +
        "<dependentAssembly><assemblyIdentity name='fixture' publicKeyToken='opaque'/><bindingRedirect oldVersion='opaque' newVersion='opaque'/>" +
        "<codeBase href='https://unvisited.invalid/private-input'/></dependentAssembly></assemblyBinding></runtime></configuration>";
    private static readonly byte[] Key = [1, 2, 3]; // Synthetic public-key blob; no signing/private-key operation.
    private static string Family => "policy.1.0." + WitnessedSecurityCatalog.GacFamilies[0];
    private static byte[] Bytes(string leaf = "publisher.config", byte[]? config = null, string mode = "good",
        AssemblyHashAlgorithm algorithm = AssemblyHashAlgorithm.Sha256)
    {
        var metadata = new MetadataBuilder(); Guid mvid = new(123, 0, 0, new byte[8]);
        metadata.AddModule(0, metadata.GetOrAddString(Family + ".dll"), metadata.GetOrAddGuid(mvid), default, default);
        metadata.AddAssembly(metadata.GetOrAddString(mode == "identity" ? "Different.Identity" : Family), new Version(8, 0, 0, 0), default,
            metadata.GetOrAddBlob(mode == "token" ? new byte[] { 4, 5, 6 } : Key), AssemblyFlags.PublicKey, algorithm);
        byte[] hash = algorithm == AssemblyHashAlgorithm.None ? [] : WitnessedSecurityPublisherPolicyInputs.Hash(config ?? Encoding.UTF8.GetBytes(Xml), (int)algorithm);
        var file = metadata.AddAssemblyFile(metadata.GetOrAddString(leaf), metadata.GetOrAddBlob(mode == "hash_length" ? new byte[] { 1 } : hash), mode == "module");
        if (mode == "files") metadata.AddAssemblyFile(metadata.GetOrAddString("extra.config"), metadata.GetOrAddBlob(hash), false);
        EntityHandle implementation = file;
        if (mode == "embedded") implementation = default;
        if (mode == "foreign") implementation = metadata.AddAssemblyReference(metadata.GetOrAddString("Elsewhere"), new Version(1, 0, 0, 0), default, default, 0, default);
        metadata.AddManifestResource(mode == "private" ? ManifestResourceAttributes.Private : ManifestResourceAttributes.Public,
            metadata.GetOrAddString("private-resource-name"), implementation, mode == "offset" ? 1u : 0u);
        if (mode == "resources") metadata.AddManifestResource(ManifestResourceAttributes.Public, metadata.GetOrAddString("second"), file, 0);
        var pe = new ManagedPEBuilder(new PEHeaderBuilder(imageCharacteristics: Characteristics.ExecutableImage | Characteristics.Dll),
            new MetadataRootBuilder(metadata), new BlobBuilder(), deterministicIdProvider: _ => new BlobContentId(mvid, 1));
        var output = new BlobBuilder(); pe.Serialize(output); return output.ToArray();
    }
    internal static void Run(RecoveryCardStore store, string root)
    {
        var good = Bytes();
        Denied(() => WitnessedSecurityManifestGraph.Parse(good)); // Ordinary parser stays single-module.
        foreach (var algorithm in new[] { AssemblyHashAlgorithm.Sha1, AssemblyHashAlgorithm.Sha256, AssemblyHashAlgorithm.Sha384, AssemblyHashAlgorithm.Sha512 })
            Require(WitnessedSecurityPublisherPolicyInputs.Parse(Bytes(algorithm: algorithm)).HashAlgorithm == (int)algorithm, "policy_file_hash_algorithm");
        foreach (string leaf in new[] { "../escape.config", "dir/escape.config", "C:escape.config", "https:escape.config", "CON.config", "COM1.config", "pub.xml", "pub.config.", new string('x', 129) + ".config" })
            Denied(() => WitnessedSecurityPublisherPolicyInputs.Parse(Bytes(leaf)));
        foreach (string mode in new[] { "module", "files", "embedded", "foreign", "offset", "private", "resources", "hash_length" })
            Denied(() => WitnessedSecurityPublisherPolicyInputs.Parse(Bytes(mode: mode)));
        Denied(() => WitnessedSecurityPublisherPolicyInputs.Parse(Bytes(algorithm: AssemblyHashAlgorithm.None)));
        Denied(() => WitnessedSecurityPublisherPolicyInputs.Parse([1, 2]));
        Denied(() => WitnessedSecurityPublisherPolicyInputs.Parse(new byte[WitnessedSecurityPublisherPolicyInputs.MaximumManifestBytes + 1]));

        foreach (string mode in new[] { "good", "missing", "empty_family", "missing_manifest", "ambiguous", "identity", "token", "case",
            "missing_link", "hash_mismatch", "dtd", "module", "embedded", "versions_budget", "linked_budget", "manifest_budget",
            "policy_break", "policy_read_throw", "policy_read_hash" })
        {
            string project = WitnessedSecurityCustodySelfTests.Fixture(root, "policy-" + mode);
            string windows = Path.Combine(project, "software-windows");
            string seed = Path.Combine(windows, "Microsoft.NET/assembly/GAC_MSIL", WitnessedSecurityCatalog.GacFamilies[0],
                "v4.0_1.0.0.0__fixture", WitnessedSecurityCatalog.GacFamilies[0] + ".dll");
            System.IO.File.WriteAllBytes(seed, WitnessedSecurityManifestGraphSelfTests.Bytes(WitnessedSecurityCatalog.GacFamilies[0], key: Key,
                publicKey: true, references: [WitnessedSecurityManifestGraphSelfTests.CoreReference]));
            string family = Path.Combine(windows, "Microsoft.NET/assembly/GAC_MSIL", mode == "case" ? Family.ToLowerInvariant() : Family);
            string directory = Path.Combine(family, "v4.0_8.0.0.0__fixture");
            if (mode == "empty_family") Directory.CreateDirectory(family);
            if (mode is not "missing" and not "empty_family")
            {
                Directory.CreateDirectory(directory);
                byte[] config = Encoding.UTF8.GetBytes(mode == "dtd" ? "<!DOCTYPE configuration SYSTEM 'https://unvisited.invalid/config'><configuration/>" : Xml);
                byte[] manifest = Bytes(config: config, mode: mode);
                if (mode == "manifest_budget") manifest = [.. manifest, .. new byte[WitnessedSecurityPublisherPolicyInputs.MaximumManifestBytes]];
                if (mode != "missing_manifest") System.IO.File.WriteAllBytes(Path.Combine(directory, Family + ".dll"), manifest);
                if (mode != "missing_link") System.IO.File.WriteAllBytes(Path.Combine(directory, "publisher.config"),
                    mode == "hash_mismatch" ? Encoding.UTF8.GetBytes("<configuration/>") : mode == "linked_budget" ? new byte[1024 * 1024 + 1] : config);
                if (mode == "ambiguous")
                {
                    string other = Path.Combine(windows, "Microsoft.NET/assembly/GAC_64", Family, "v4.0_9.0.0.0__fixture");
                    Directory.CreateDirectory(other); System.IO.File.WriteAllBytes(Path.Combine(other, Family + ".dll"), manifest);
                    System.IO.File.WriteAllBytes(Path.Combine(other, "publisher.config"), config);
                }
                if (mode == "versions_budget") for (int n = 0; n < 17; n++) Directory.CreateDirectory(Path.Combine(family, "v4.0_" + n + "__fixture"));
            }
            var reader = new WitnessedSecurityCustodySelfTests.Reader(mode.StartsWith("policy_", StringComparison.Ordinal) ? mode : "ok");
            bool rejected = mode is "missing_link" or "hash_mismatch" or "dtd" or "module" or "embedded" or "versions_budget" or
                "linked_budget" or "manifest_budget" or "policy_break" or "policy_read_throw" or "policy_read_hash";
            if (rejected)
            {
                Denied(() => WitnessedSecurityCustodySession.ForSoftwareVerification(project, store, reader));
                Require(reader.Leases.All(x => x.Disposed) && reader.Disposals.SequenceEqual(reader.Leases.Select(x => x.Number).Reverse()),
                    "policy_failure_reverse_cleanup_" + mode); continue;
            }
            using var owner = WitnessedSecurityCustodySession.ForSoftwareVerification(project, store, reader);
            using var borrow = owner.BorrowForRead(); var summary = borrow.Publish(); var policy = summary.PublisherPolicyInputs!;
            var request = policy.Requests.Single(x => x.Input.Identity.Name == WitnessedSecurityCatalog.GacFamilies[0]);
            Require(!policy.PublisherPolicyInputsAcquired && !policy.HostOverrideInputsAcquired && !policy.BindingPolicyResolved &&
                !policy.ActualLoadedSelectionVerified && !policy.NativeImageEligibilityVerified && policy.UnobservedHostInputs.Count == 3,
                "policy_and_host_claim_limits");
            Require(request.Status == (mode == "ambiguous" ? "ambiguous_family_identity_candidates" :
                mode is "missing" or "empty_family" or "missing_manifest" or "identity" or "token" ? "missing_in_held_scope" : "one_family_identity_candidate"),
                "policy_candidate_status_" + mode);
            Require(policy.Requests.Any(x => x.Status == "unsupported_or_not_strong_named"), "weak_identity_is_not_policy_absence");
            int count = reader.Leases.Count, reads = reader.PolicyReads;
            var second = borrow.Publish();
            Require(ReferenceEquals(policy, second.PublisherPolicyInputs) && count == reader.Leases.Count && reads == reader.PolicyReads,
                "publisher_frozen_no_discovery_or_config_reread");
            if (policy.Candidates.Count > 0)
            {
                string json = JsonSerializer.Serialize(policy.Candidates);
                Require(!json.Contains("publisher.config", StringComparison.Ordinal) && !json.Contains("private-resource-name", StringComparison.Ordinal) &&
                    !json.Contains("unvisited.invalid", StringComparison.Ordinal), "publisher_no_raw_link_resource_or_uri");
                Require(policy.Candidates.All(x => x.Config.Role == "publisher" && x.Config.ExternalReferenceSyntaxCount == 1), "publisher_config_syntax_only");
                reader.Leases.Last().Break(); Denied(() => borrow.Publish());
            }
        }
        // Same family/MVID but changed linked bytes must change both policy and whole custody binding.
        var bindings = new List<(string Policy, string Binding)>();
        foreach (string value in new[] { "a", "b" })
        {
            string project = WitnessedSecurityCustodySelfTests.Fixture(root, "policy-digest-" + value);
            string windows = Path.Combine(project, "software-windows");
            string seed = Path.Combine(windows, "Microsoft.NET/assembly/GAC_MSIL", WitnessedSecurityCatalog.GacFamilies[0],
                "v4.0_1.0.0.0__fixture", WitnessedSecurityCatalog.GacFamilies[0] + ".dll");
            System.IO.File.WriteAllBytes(seed, WitnessedSecurityManifestGraphSelfTests.Bytes(WitnessedSecurityCatalog.GacFamilies[0], key: Key, publicKey: true));
            string directory = Path.Combine(windows, "Microsoft.NET/assembly/GAC_MSIL", Family, "v4.0_8.0.0.0__fixture");
            Directory.CreateDirectory(directory); byte[] config = Encoding.UTF8.GetBytes("<configuration value='" + value + "'/>");
            System.IO.File.WriteAllBytes(Path.Combine(directory, Family + ".dll"), Bytes(config: config));
            System.IO.File.WriteAllBytes(Path.Combine(directory, "publisher.config"), config);
            using var owner = WitnessedSecurityCustodySession.ForSoftwareVerification(project, store, new WitnessedSecurityCustodySelfTests.Reader());
            using var borrow = owner.BorrowForRead(); var summary = borrow.Publish(); bindings.Add((summary.PublisherPolicyInputs!.Sha256, summary.BindingSha256));
        }
        Require(bindings[0].Policy != bindings[1].Policy && bindings[0].Binding != bindings[1].Binding, "linked_input_changes_custody_digest");
    }
    private static void Require(bool value, string reason) { if (!value) throw new GateS2Exception(reason); }
    private static void Denied(Action action)
    { try { action(); } catch (Exception e) when (e is GateS2Exception or BadImageFormatException or System.Xml.XmlException or IOException) { return; } throw new GateS2Exception("policy_negative_accepted"); }
}
