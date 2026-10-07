using System.Text;
using System.Xml;

namespace Wvac.FirstSoundGateS2;

internal static class WitnessedSecurityLoaderInputsSelfTests
{
    private const string AssemblyNamespace = "urn:schemas-microsoft-com:asm.v1";
    private const string AppPath = "software-windows/System32/WindowsPowerShell/v1.0/powershell.exe.config";
    private static WitnessedSecurityLoaderInputs.Document Parse(string xml) =>
        WitnessedSecurityLoaderInputs.Parse(Encoding.UTF8.GetBytes(xml), "application", "fixture/app");

    internal static void Run(RecoveryCardStore store, string root)
    {
        var empty = Parse("<configuration/>");
        Require(empty.RuntimeSectionCount == 0 && empty.StartupSectionCount == 0 && empty.Elements.Count == 1,
            "loader_absent_sections_preserved");
        var example = Parse("<configuration><startup useLegacyV2RuntimeActivationPolicy='true'><supportedRuntime version='v4.0'/></startup>" +
            "<runtime><assemblyBinding xmlns='" + AssemblyNamespace + "' appliesTo='v4.0.30319'><publisherPolicy apply='no'/>" +
            "<probing privatePath='bin'/><qualifyAssembly partialName='Fixture' fullName='opaque'/>" +
            "<dependentAssembly><assemblyIdentity name='Fixture' publicKeyToken='0123456789abcdef' culture='neutral'/>" +
            "<bindingRedirect oldVersion='0.0.0.0-1.0.0.0' newVersion='2.0.0.0'/>" +
            "<codeBase version='2.0.0.0' href='https://unvisited.invalid/private.dll'/></dependentAssembly></assemblyBinding></runtime></configuration>");
        Require(example.RuntimeSectionCount == 1 && example.StartupSectionCount == 1 && example.UnsupportedLoaderElementCount == 0 &&
            example.ExternalReferenceSyntaxCount == 1 && example.Elements.Count(x => x.Classification == "binding_directive_syntax") == 7,
            "loader_structural_positions_only");
        Require(example.Elements.Single(x => x.Name == "codeBase").Attributes.Single(x => x.Name == "href").ValueCharacters > 0,
            "loader_location_values_digest_only");
        var misplaced = Parse("<configuration><runtime><assemblyBinding><dependentAssembly/></assemblyBinding>" +
            "<codeBase xmlns='" + AssemblyNamespace + "' href='unvisited'/><unknown/></runtime></configuration>");
        Require(misplaced.UnsupportedLoaderElementCount == 4, "wrong_namespace_and_position_not_supported");
        Require(Parse("<configuration><runtime xmlns='unknown'><unknown/></runtime></configuration>").UnsupportedLoaderElementCount == 2,
            "wrong_namespace_loader_section_not_outside_scope");
        var duplicates = Parse("<configuration><runtime/><runtime/><startup/><startup/></configuration>");
        Require(duplicates.RuntimeSectionCount == 2 && duplicates.StartupSectionCount == 2, "duplicate_sections_never_first_wins");
        var unknown = Parse("<configuration configSource='unvisited'><other file='unvisited'><item>private-text</item></other>" +
            "<runtime configSource='unvisited'><unknown custom='private-value'>private-text</unknown></runtime></configuration>");
        Require(unknown.ExternalReferenceSyntaxCount == 3 && unknown.UnsupportedLoaderElementCount == 1 &&
            unknown.Content.Any(x => x.ValueCharacters == 12) && unknown.Elements.Single(x => x.Name == "other").Classification == "outside_loader_scope",
            "unknown_sections_and_text_accounted_without_activation");
        var changed = Parse("<configuration><runtime><unknown custom='different-value'>private-text</unknown></runtime></configuration>");
        Require(unknown.Elements.Single(x => x.Name == "unknown").Attributes[0].ValueSha256 !=
            changed.Elements.Single(x => x.Name == "unknown").Attributes[0].ValueSha256, "value_change_alters_digest");
        Require(!System.Text.Json.JsonSerializer.Serialize(unknown).Contains("private-text", StringComparison.Ordinal) &&
            !System.Text.Json.JsonSerializer.Serialize(unknown).Contains("private-value", StringComparison.Ordinal), "raw_values_not_published");
        var privateNs = Parse("<configuration xmlns:p='urn:private-uri'><runtime><p:unknown p:value='private-value'/></runtime></configuration>");
        var otherNs = Parse("<configuration xmlns:p='urn:changed-uri'><runtime><p:unknown p:value='private-value'/></runtime></configuration>");
        var nsElement = privateNs.Elements.Single(x => x.Name == "unknown");
        var otherElement = otherNs.Elements.Single(x => x.Name == "unknown");
        Require(!System.Text.Json.JsonSerializer.Serialize(privateNs).Contains("urn:private-uri", StringComparison.Ordinal) &&
            nsElement.Namespace == "unknown" && nsElement.Attributes.Single().Namespace == "unknown" &&
            nsElement.NamespaceSha256 != otherElement.NamespaceSha256 &&
            nsElement.Attributes.Single().NamespaceSha256 != otherElement.Attributes.Single().NamespaceSha256,
            "namespace_values_never_reappear_as_raw_expanded_names");
        DeniedMutation(() => ((IList<WitnessedSecurityLoaderInputs.Element>)example.Elements).Clear());
        DeniedMutation(() => ((IList<WitnessedSecurityLoaderInputs.Attribute>)example.Elements[1].Attributes).Clear());
        DeniedMutation(() => ((IList<WitnessedSecurityLoaderInputs.Content>)unknown.Content).Clear());
        byte[] utf16 = [0xff, 0xfe, .. Encoding.Unicode.GetBytes("<?xml version='1.0' encoding='utf-16'?><configuration/>")];
        Require(WitnessedSecurityLoaderInputs.Parse(utf16, "machine", "fixture/machine").Elements.Count == 1, "declared_encoding_used");
        foreach (string bad in new[] { "", "<configuration>", "<other/>", "<configuration xmlns='unknown'/>",
            "<configuration/><configuration/>", "<configuration a='1' a='2'/>",
            "<!DOCTYPE configuration [<!ENTITY local 'unvisited'>]><configuration>&local;</configuration>",
            "<!DOCTYPE configuration SYSTEM 'https://unvisited.invalid/config'><configuration/>",
            "<configuration a='" + new string('v', WitnessedSecurityLoaderInputs.MaximumValueCharacters + 1) + "'/>",
            "<configuration><!--" + new string('v', WitnessedSecurityLoaderInputs.MaximumValueCharacters + 1) + "--></configuration>",
            "<configuration>" + string.Concat(Enumerable.Repeat("<x>", 32)) + string.Concat(Enumerable.Repeat("</x>", 32)) + "</configuration>",
            "<configuration>" + string.Concat(Enumerable.Repeat("<x/>", WitnessedSecurityLoaderInputs.MaximumElements)) + "</configuration>",
            "<configuration>" + string.Concat(Enumerable.Repeat("<!--c-->", WitnessedSecurityLoaderInputs.MaximumContentNodes + 1)) + "</configuration>",
            "<configuration>" + string.Concat(Enumerable.Repeat("<x a='1' b='2' c='3' d='4' e='5'/>", 3277)) + "</configuration>" })
            Denied(() => Parse(bad));
        Denied(() => WitnessedSecurityLoaderInputs.Parse(new byte[WitnessedSecurityLoaderInputs.MaximumFileBytes + 1], "application", "fixture"));
        Denied(() => WitnessedSecurityLoaderInputs.Parse([0xff], "application", "fixture"));
        Denied(() => WitnessedSecurityLoaderInputs.Parse(Encoding.UTF8.GetBytes("<configuration/>"), "publisher", "fixture"));

        string aPath = WitnessedSecurityCustodySelfTests.Fixture(root, "loader-a");
        string bPath = WitnessedSecurityCustodySelfTests.Fixture(root, "loader-b");
        System.IO.File.WriteAllText(Path.Combine(bPath, AppPath), "<configuration><runtime configSource='unvisited'><unknown/></runtime></configuration>");
        var reader = new WitnessedSecurityCustodySelfTests.Reader();
        using var a = WitnessedSecurityCustodySession.ForSoftwareVerification(aPath, store, reader);
        using var b = WitnessedSecurityCustodySession.ForSoftwareVerification(bPath, store, new WitnessedSecurityCustodySelfTests.Reader());
        using var ba = a.BorrowForRead(); using var bb = b.BorrowForRead();
        var first = ba.Publish(); var second = bb.Publish();
        var loader = first.LoaderInputs!;
        Require(loader.Documents.Count == 2 && loader.Documents.Select(x => x.Role).SequenceEqual(new[] { "application", "machine" }) &&
            !loader.BindingPolicyResolved && !loader.PublisherPolicyInputsAcquired && !loader.HostOverrideInputsAcquired &&
            !loader.ActualLoadedSelectionVerified && !loader.NativeImageEligibilityVerified, "loader_unproven_boundaries");
        Require(first.ManifestGraph!.Sha256 == second.ManifestGraph!.Sha256 && loader.Sha256 != second.LoaderInputs!.Sha256 &&
            first.BindingSha256 != second.BindingSha256, "configuration_alone_changes_custody_binding");
        DeniedMutation(() => ((IList<WitnessedSecurityLoaderInputs.Document>)loader.Documents).Clear());
        int count = reader.Leases.Count;
        Require(ReferenceEquals(loader, ba.Publish().LoaderInputs) && reader.Leases.Count == count, "publication_does_not_read_or_extend_config");

        foreach (string mode in new[] { "loader_break", "loader_read_throw", "loader_read_hash", "loader_invalid_xml", "loader_oversize" })
        {
            string fixture = WitnessedSecurityCustodySelfTests.Fixture(root, mode);
            if (mode == "loader_invalid_xml") System.IO.File.WriteAllText(Path.Combine(fixture, AppPath), "<configuration>");
            if (mode == "loader_oversize") System.IO.File.WriteAllBytes(Path.Combine(fixture, AppPath), new byte[WitnessedSecurityLoaderInputs.MaximumFileBytes + 1]);
            var bad = new WitnessedSecurityCustodySelfTests.Reader(mode);
            Denied(() => WitnessedSecurityCustodySession.ForSoftwareVerification(fixture, store, bad));
            Require(bad.Leases.All(x => x.Disposed) && bad.Disposals.SequenceEqual(bad.Leases.Select(x => x.Number).Reverse()),
                "loader_acquisition_failure_reverse_cleanup_" + mode);
        }
    }
    private static void Require(bool condition, string reason) { if (!condition) throw new GateS2Exception(reason); }
    private static void Denied(Action action)
    { try { action(); } catch (Exception e) when (e is GateS2Exception or XmlException or IOException) { return; } throw new GateS2Exception("loader_negative_accepted"); }
    private static void DeniedMutation(Action action)
    { try { action(); } catch (NotSupportedException) { return; } throw new GateS2Exception("loader_mutable_result"); }
}
