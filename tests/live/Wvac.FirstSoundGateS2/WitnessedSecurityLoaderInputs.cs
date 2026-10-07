using System.Security.Cryptography;
using System.Text;
using System.Xml;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// Held configuration syntax only. No CLR policy evaluation, config-section activation or path following.
internal sealed class WitnessedSecurityLoaderInputs
{
    internal const int MaximumFileBytes = 1024 * 1024;
    internal const int MaximumElements = 4096, MaximumAttributes = 16384, MaximumContentNodes = 8192;
    internal const int MaximumDepth = 32, MaximumValueCharacters = 8192;
    private const string AssemblyNamespace = "urn:schemas-microsoft-com:asm.v1";
    internal IReadOnlyList<Document> Documents { get; }
    internal string Sha256 { get; }
    internal bool BindingPolicyResolved => false;
    internal bool PublisherPolicyInputsAcquired => false;
    internal bool HostOverrideInputsAcquired => false;
    internal bool ActualLoadedSelectionVerified => false;
    internal bool NativeImageEligibilityVerified => false;

    private WitnessedSecurityLoaderInputs(IEnumerable<Document> documents)
    {
        Documents = Array.AsReadOnly(documents.ToArray());
        Sha256 = WitnessedRecoveryCodec.Digest(new { domain = "WVAC_HELD_LOADER_CONFIG_SYNTAX_V1", documents = Documents });
    }

    internal static WitnessedSecurityLoaderInputs Acquire(string windows,
        Func<string, IFixedFileContentLease> heldFile, Action confirm)
    {
        List<Document> documents = [];
        foreach (var input in new[] {
            (Role: "application", Path: "System32/WindowsPowerShell/v1.0/powershell.exe.config"),
            (Role: "machine", Path: "Microsoft.NET/Framework64/v4.0.30319/Config/machine.config") })
        {
            confirm(); var lease = heldFile(Path.Combine(windows, input.Path)); confirm();
            var identity = lease.Identity;
            if (identity.Length is <= 0 or > MaximumFileBytes) throw Rejected();
            byte[]? bytes = null;
            try
            {
                bytes = lease.ReadVerifiedFileBytes(MaximumFileBytes);
                if (bytes.LongLength != identity.Length || RecoveryCard.Sha256Hex(bytes) != identity.Sha256) throw Rejected();
                documents.Add(Parse(bytes, input.Role, identity.LogicalId));
                confirm();
            }
            finally { if (bytes is not null) CryptographicOperations.ZeroMemory(bytes); }
        }
        confirm(); return new(documents);
    }

    internal static Document Parse(byte[] bytes, string role, string logicalId)
        => ParseDocument(bytes, role, logicalId, publisher: false);

    internal static Document ParsePublisher(byte[] bytes, string logicalId)
        => ParseDocument(bytes, "publisher", logicalId, publisher: true);

    private static Document ParseDocument(byte[] bytes, string role, string logicalId, bool publisher)
    {
        if (bytes.Length is 0 or > MaximumFileBytes ||
            (publisher ? role != "publisher" : role is not "application" and not "machine")) throw Rejected();
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null,
            MaxCharactersInDocument = MaximumFileBytes, ConformanceLevel = ConformanceLevel.Document };
        using var reader = XmlReader.Create(new MemoryStream(bytes, writable: false), settings);
        List<Element> elements = []; List<Content> content = []; List<Element> ancestors = [];
        int attributes = 0; bool sawRoot = false;
        while (reader.Read())
        {
            if (reader.Depth >= MaximumDepth) throw Rejected();
            if (reader.NodeType == XmlNodeType.Element)
            {
                if (elements.Count >= MaximumElements) throw Rejected();
                if (reader.Depth == 0)
                {
                    if (sawRoot || reader.LocalName != "configuration" || reader.NamespaceURI != "") throw Rejected();
                    sawRoot = true;
                }
                if (ancestors.Count != reader.Depth) throw Rejected();
                string name = Name(reader.LocalName), ns = NamespaceKind(reader.NamespaceURI), nsHash = NamespaceDigest(reader.NamespaceURI);
                List<Attribute> attrs = [];
                if (reader.MoveToFirstAttribute())
                {
                    do
                    {
                        if (++attributes > MaximumAttributes) throw Rejected();
                        attrs.Add(new(Name(reader.LocalName), NamespaceKind(reader.NamespaceURI), NamespaceDigest(reader.NamespaceURI),
                            reader.Value.Length, ValueDigest(reader.Value)));
                    } while (reader.MoveToNextAttribute());
                    reader.MoveToElement();
                }
                // Classification recognizes a documented structural position, never a valid/effective policy.
                var element = new Element(elements.Count + 1, ancestors.LastOrDefault()?.Id ?? 0, name, ns, nsHash,
                    Classify(ancestors, name, ns), Array.AsReadOnly(attrs.OrderBy(x => x.Namespace, StringComparer.Ordinal)
                        .ThenBy(x => x.NamespaceSha256, StringComparer.Ordinal)
                        .ThenBy(x => x.Name, StringComparer.Ordinal).ToArray()));
                elements.Add(element);
                if (!reader.IsEmptyElement) ancestors.Add(element);
            }
            else if (reader.NodeType == XmlNodeType.EndElement)
            {
                if (ancestors.Count != reader.Depth + 1) throw Rejected();
                ancestors.RemoveAt(ancestors.Count - 1);
            }
            else
            {
                if (content.Count >= MaximumContentNodes) throw Rejected();
                content.Add(new(ancestors.LastOrDefault()?.Id ?? 0, (int)reader.NodeType,
                    reader.Value.Length, ValueDigest(reader.Value)));
            }
        }
        if (!sawRoot || ancestors.Count != 0) throw Rejected();
        return new(role, logicalId, RecoveryCard.Sha256Hex(bytes),
            Array.AsReadOnly(elements.ToArray()), Array.AsReadOnly(content.ToArray()));
    }
    private static string Classify(IReadOnlyList<Element> parents, string name, string ns)
    {
        if (parents.Count == 0) return "configuration_syntax";
        if (parents.Count == 1 && name is "startup" or "runtime")
            return ns == "none" ? "loader_section_syntax" : "unsupported_loader_syntax";
        bool loader = parents.Count > 1 && parents[1].Name is "startup" or "runtime";
        if (!loader) return "outside_loader_scope";
        bool runtime = parents[1].Name == "runtime" && parents[1].Namespace == "none";
        bool startup = parents[1].Name == "startup" && parents[1].Namespace == "none";
        if (startup && parents.Count == 2 && ns == "none" && name == "supportedRuntime") return "startup_directive_syntax";
        if (runtime && parents.Count == 2 && ns == "none" && name is "AppContextSwitchOverrides" or "loadFromRemoteSources" or "disableCachingBindingFailures")
            return "runtime_directive_syntax";
        if (runtime && ns == "assembly_v1")
        {
            if (parents.Count == 2 && name == "assemblyBinding") return "binding_group_syntax";
            if (parents.Count == 3 && parents[2].Name == "assemblyBinding" && parents[2].Namespace == "assembly_v1" &&
                name is "dependentAssembly" or "probing" or "publisherPolicy" or "qualifyAssembly") return "binding_directive_syntax";
            if (parents.Count == 4 && parents[2].Name == "assemblyBinding" && parents[2].Namespace == "assembly_v1" &&
                parents[3].Name == "dependentAssembly" && parents[3].Namespace == "assembly_v1" &&
                name is "assemblyIdentity" or "bindingRedirect" or "codeBase" or "publisherPolicy") return "binding_directive_syntax";
        }
        return "unsupported_loader_syntax";
    }
    private static string Name(string value) => value.Length is > 0 and <= 128 ? value : throw Rejected();
    private static string NamespaceKind(string value) => value switch {
        "" => "none", AssemblyNamespace => "assembly_v1", "http://www.w3.org/2000/xmlns/" => "namespace_declaration",
        "http://www.w3.org/XML/1998/namespace" => "xml", _ => "unknown" };
    private static string NamespaceDigest(string value) => value.Length <= 512 ? ValueDigest(value) : throw Rejected();
    private static string ValueDigest(string value)
    {
        if (value.Length > MaximumValueCharacters) throw Rejected();
        byte[] utf8 = Encoding.UTF8.GetBytes(value);
        try { return RecoveryCard.Sha256Hex(utf8); }
        finally { CryptographicOperations.ZeroMemory(utf8); }
    }
    private static GateS2Exception Rejected() => new("security_loader_inputs_rejected");
    public override string ToString() => nameof(WitnessedSecurityLoaderInputs);
    internal sealed record Attribute(string Name, string Namespace, string NamespaceSha256, int ValueCharacters, string ValueSha256);
    internal sealed record Element(int Id, int ParentId, string Name, string Namespace, string NamespaceSha256, string Classification, IReadOnlyList<Attribute> Attributes);
    internal sealed record Content(int ParentId, int NodeType, int ValueCharacters, string ValueSha256);
    internal sealed record Document(string Role, string LogicalId, string FileSha256, IReadOnlyList<Element> Elements, IReadOnlyList<Content> Content)
    {
        internal int RuntimeSectionCount => Elements.Count(x => x.ParentId == 1 && x.Name == "runtime" && x.Namespace == "none");
        internal int StartupSectionCount => Elements.Count(x => x.ParentId == 1 && x.Name == "startup" && x.Namespace == "none");
        internal int UnsupportedLoaderElementCount => Elements.Count(x => x.Classification == "unsupported_loader_syntax");
        internal int ExternalReferenceSyntaxCount => Elements.Sum(x => x.Attributes.Count(a => a.Namespace == "none" && a.Name is "configSource" or "file" or "href"));
        public override string ToString() => nameof(Document);
    }
}
