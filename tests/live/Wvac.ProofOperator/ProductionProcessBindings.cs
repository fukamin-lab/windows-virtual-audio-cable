using System.Buffers.Binary;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Wvac.ProofOperator;

internal enum FixedBindingPathKind
{
    File,
    Directory,
    DirectoryMembership,
    OutputDirectoryMembership,
    ExactDirectoryMembership,
}

internal sealed class FixedBindingPath
{
    internal FixedBindingPath(
        string logicalId,
        string path,
        FixedBindingPathKind kind,
        string? expectedMembershipSha256 = null)
    {
        if (string.IsNullOrWhiteSpace(logicalId) || logicalId.Length > 160 ||
            logicalId.Any(static value =>
                !(char.IsAsciiLetterOrDigit(value) || value is '.' or '_' or '/' or '-')) ||
            !System.IO.Path.IsPathFullyQualified(path) ||
            (kind is FixedBindingPathKind.DirectoryMembership or
                FixedBindingPathKind.OutputDirectoryMembership or
                FixedBindingPathKind.ExactDirectoryMembership
                ? expectedMembershipSha256 is null ||
                    !ContractPatterns.IsSha256(expectedMembershipSha256)
                : expectedMembershipSha256 is not null))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        LogicalId = logicalId;
        Path = path;
        Kind = kind;
        ExpectedMembershipSha256 = expectedMembershipSha256;
    }

    internal string LogicalId { get; }

    internal string Path { get; }

    internal FixedBindingPathKind Kind { get; }

    internal string? ExpectedMembershipSha256 { get; }

    public override string ToString() => nameof(FixedBindingPath);
}

internal sealed class FixedFileIdentity
{
    internal FixedFileIdentity(
        string logicalId,
        FixedBindingPathKind kind,
        uint volumeSerialNumber,
        ulong fileIndex,
        long length,
        long lastWriteFileTime,
        uint attributes,
        string sha256)
    {
        LogicalId = logicalId;
        Kind = kind;
        VolumeSerialNumber = volumeSerialNumber;
        FileIndex = fileIndex;
        Length = length;
        LastWriteFileTime = lastWriteFileTime;
        Attributes = attributes;
        Sha256 = sha256;
    }

    internal string LogicalId { get; }

    internal FixedBindingPathKind Kind { get; }

    internal uint VolumeSerialNumber { get; }

    internal ulong FileIndex { get; }

    internal long Length { get; }

    internal long LastWriteFileTime { get; }

    internal uint Attributes { get; }

    internal string Sha256 { get; }

    internal bool Matches(FixedFileIdentity other) =>
        string.Equals(LogicalId, other.LogicalId, StringComparison.Ordinal) &&
        Kind == other.Kind &&
        VolumeSerialNumber == other.VolumeSerialNumber &&
        FileIndex == other.FileIndex &&
            (Kind != FixedBindingPathKind.File ||
                (Length == other.Length && LastWriteFileTime == other.LastWriteFileTime)) &&
        Attributes == other.Attributes &&
        string.Equals(Sha256, other.Sha256, StringComparison.Ordinal);

    public override string ToString() => nameof(FixedFileIdentity);
}

internal interface IFixedFileIdentityLease : IDisposable
{
    NamespaceCompletionObservation? NamespaceCompletion => null;
    FixedFileIdentity Identity { get; }

    Task BreakRequested { get; }

    CancellationToken BreakCancellationToken { get; }

    bool IsBreakRequested { get; }

    bool ConfirmCurrent();
}

// Bounded bytes from the retained file handle. No caller path or raw handle is exposed.
internal interface IFixedFileContentLease : IFixedFileIdentityLease
{
    byte[] ReadVerifiedFileBytes(int maximumBytes);
}

internal interface IDirectoryNamespaceLease : IDisposable
{
    NamespaceCompletionObservation? Completion => null;
    Task BreakRequested { get; }

    CancellationToken BreakCancellationToken { get; }

    bool IsBreakRequested { get; }
}

internal interface IDirectoryNamespaceLeaseFactory
{
    IDirectoryNamespaceLease Acquire(string path);
}

internal interface IFixedFileIdentityReader
{
    IFixedFileIdentityLease OpenVerified(FixedBindingPath bindingPath);
}

internal interface IFixedProcessBindingCatalog : IFixedProcessLocationResolver
{
    IReadOnlyList<FixedProcessOperation> SessionOperations { get; }

    IReadOnlyList<FixedBindingPath> GetBindingPaths(FixedProcessOperation operation);
}

internal sealed class VerifiedPinSet
{
    internal VerifiedPinSet(
        string pinSetSha256,
        IReadOnlyDictionary<string, string> packageSha256,
        IReadOnlyDictionary<string, string> toolPins,
        byte[] canonical)
    {
        PinSetSha256 = pinSetSha256;
        PackageSha256 = packageSha256;
        ToolPins = toolPins;
        Canonical = canonical;
    }

    internal string PinSetSha256 { get; }

    internal IReadOnlyDictionary<string, string> PackageSha256 { get; }

    internal IReadOnlyDictionary<string, string> ToolPins { get; }

    internal byte[] Canonical { get; }

    public override string ToString() => nameof(VerifiedPinSet);
}

internal static class VerifiedPinSetParser
{
    private const string Schema = "WVAC_X64_VERIFIED_PIN_SET_V1";
    private const string DigestDomain = "WVAC_X64_PIN_SET_V1";
    private const string DigestName = "pin-set";
    private const int MaximumSampleBytes = 128 * 1024;
    private static readonly string[] PackageNames = ["inf", "sys", "cat"];
    private static readonly string[] ToolNames =
    [
        "readiness", "observer", "liveHarness", "protectedReceipts", "devgen", "inf2cat",
        "signtool", "pnputil",
    ];
    private static readonly IReadOnlyDictionary<string, string> FixedPackageHashes =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["inf"] = "731f25e1e30ee649307cb47bb9d0f2051c2cb8a14a35f62bbdbdf377c65d954f",
            ["sys"] = "ee8cea668f2b76ce5417739c1eb664f6ecfa26a926aa161e946306be71c22b2f",
            ["cat"] = "eaf3cd955b8275f79967e05d7704a876877c7b50edda8849f4fc1b3d2825aa5c",
        };
    private static readonly IReadOnlyDictionary<string, string> FixedDirectToolHashes =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["devgen"] = "ad37b38853566b750bf4b6cb21eefe771e567e6cdb9c7a79c716a0e64bd23170",
            ["inf2cat"] = "b594728d38b271979367abc8060a971b8e42422738009be126710b1f5dd0fcbc",
            ["signtool"] = "010b6a17fd7803e3fc74af1f2e89bbd2bd225aab5f3368f4ed7d7ea4a09eb287",
        };

    internal static VerifiedPinSet Parse(ReadOnlySpan<byte> sample, string expectedPinSetSha256)
    {
        if (!ContractPatterns.IsSha256(expectedPinSetSha256) ||
            sample.Length == 0 || sample.Length > MaximumSampleBytes)
        {
            throw new OperatorException(OperatorReason.PinGateFailed);
        }

        byte[] json = RequireSingleJsonLine(sample);
        try
        {
            using JsonDocument document = StrictJson.Parse(json);
            Dictionary<string, JsonElement> root = StrictJson.RequireObject(
                document.RootElement,
                "schema",
                "mutatesSystem",
                "sourceCommit",
                "sourceTree",
                "observerSourceCommit",
                "observerSourceTree",
                "packageSha256",
                "toolPins",
                "pinSetSha256");
            StrictJson.RequireLiteral(root["schema"], Schema);
            if (StrictJson.RequireBoolean(root["mutatesSystem"]))
            {
                throw new OperatorException(OperatorReason.PinGateFailed);
            }

            string sourceCommit = StrictJson.RequireGitObject(root["sourceCommit"]);
            string sourceTree = StrictJson.RequireGitObject(root["sourceTree"]);
            string observerCommit = StrictJson.RequireGitObject(root["observerSourceCommit"]);
            string observerTree = StrictJson.RequireGitObject(root["observerSourceTree"]);
            IReadOnlyDictionary<string, string> package = RequireHashMap(
                root["packageSha256"],
                PackageNames);
            IReadOnlyDictionary<string, string> tools = RequireHashMap(root["toolPins"], ToolNames);
            RequireFixedHashes(package, FixedPackageHashes);
            RequireFixedHashes(tools, FixedDirectToolHashes);

            JsonElement unsigned = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["schema"] = Schema,
                ["mutatesSystem"] = false,
                ["sourceCommit"] = sourceCommit,
                ["sourceTree"] = sourceTree,
                ["observerSourceCommit"] = observerCommit,
                ["observerSourceTree"] = observerTree,
                ["packageSha256"] = package,
                ["toolPins"] = tools,
            });
            byte[] canonicalUnsigned = StrictJson.Canonicalize(unsigned);
            string computed;
            try
            {
                using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                hash.AppendData(Encoding.UTF8.GetBytes(DigestDomain));
                hash.AppendData([0]);
                hash.AppendData(Encoding.UTF8.GetBytes(DigestName));
                hash.AppendData([0]);
                hash.AppendData(canonicalUnsigned);
                computed = Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(canonicalUnsigned);
            }

            string supplied = StrictJson.RequireSha256(root["pinSetSha256"]);
            if (!string.Equals(computed, supplied, StringComparison.Ordinal) ||
                !string.Equals(computed, expectedPinSetSha256, StringComparison.Ordinal))
            {
                throw new OperatorException(OperatorReason.PinGateFailed);
            }

            JsonElement normalized = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["schema"] = Schema,
                ["mutatesSystem"] = false,
                ["sourceCommit"] = sourceCommit,
                ["sourceTree"] = sourceTree,
                ["observerSourceCommit"] = observerCommit,
                ["observerSourceTree"] = observerTree,
                ["packageSha256"] = package,
                ["toolPins"] = tools,
                ["pinSetSha256"] = computed,
            });
            return new VerifiedPinSet(
                computed,
                package,
                tools,
                StrictJson.Canonicalize(normalized));
        }
        catch (OperatorException exception) when (exception.Reason == OperatorReason.InvalidRequest)
        {
            throw new OperatorException(OperatorReason.PinGateFailed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    private static byte[] RequireSingleJsonLine(ReadOnlySpan<byte> sample)
    {
        if (sample.StartsWith(Encoding.UTF8.Preamble) || sample.IndexOf((byte)0) >= 0)
        {
            throw new OperatorException(OperatorReason.PinGateFailed);
        }

        ReadOnlySpan<byte> json = sample;
        if (json.EndsWith("\r\n"u8))
        {
            json = json[..^2];
        }
        else if (json.EndsWith("\n"u8))
        {
            json = json[..^1];
        }
        if (json.Length == 0 || json.IndexOfAny((byte)'\r', (byte)'\n') >= 0)
        {
            throw new OperatorException(OperatorReason.PinGateFailed);
        }

        return json.ToArray();
    }

    private static IReadOnlyDictionary<string, string> RequireHashMap(
        JsonElement element,
        string[] exactNames)
    {
        Dictionary<string, JsonElement> raw = StrictJson.RequireObject(element, exactNames);
        Dictionary<string, string> normalized = new(StringComparer.Ordinal);
        foreach (string name in exactNames)
        {
            normalized.Add(name, StrictJson.RequireSha256(raw[name]));
        }

        return normalized;
    }

    private static void RequireFixedHashes(
        IReadOnlyDictionary<string, string> actual,
        IReadOnlyDictionary<string, string> expected)
    {
        foreach ((string name, string hash) in expected)
        {
            if (!actual.TryGetValue(name, out string? actualHash) ||
                !string.Equals(actualHash, hash, StringComparison.Ordinal))
            {
                throw new OperatorException(OperatorReason.PinGateFailed);
            }
        }
    }
}

internal sealed class PinBoundProcessBindingController :
    IFixedProcessLocationResolver,
    IFixedProcessBindingVerifier
{
    private readonly object _gate = new();
    private readonly IFixedProcessBindingCatalog _catalog;
    private readonly IFixedFileIdentityReader _identities;
    private Dictionary<string, FixedFileIdentity>? _bootstrapIdentities;
    private Dictionary<string, FixedFileIdentity>? _sessionIdentities;
    private int _confirmedBootstrapLaunches;
    private bool _active;
    private bool _poisoned;
    private static readonly object QuarantineGate = new();
    private static readonly List<IReadOnlyList<IFixedFileIdentityLease>> QuarantinedLeases = [];

    internal PinBoundProcessBindingController(
        IFixedProcessBindingCatalog catalog,
        IFixedFileIdentityReader identities)
    {
        _catalog = catalog;
        _identities = identities;
    }

    internal bool IsActive
    {
        get
        {
            lock (_gate)
            {
                return _active && !_poisoned;
            }
        }
    }

    internal bool IsPoisoned
    {
        get
        {
            lock (_gate)
            {
                return _poisoned;
            }
        }
    }

    internal string? ApprovedPinSetSha256 { get; private set; }

    public FixedProcessLocation Resolve(
        FixedProcessOperation operation,
        FixedExecutable executable) => _catalog.Resolve(operation, executable);

    public IFixedProcessBindingLease? TryAcquire(
        FixedProcessRequest request,
        FixedProcessLocation location)
    {
        lock (_gate)
        {
            if (_poisoned || !LocationMatches(
                    location,
                    _catalog.Resolve(request.Operation, request.Executable)))
            {
                return null;
            }

            bool bootstrap = !_active;
            if ((bootstrap && request.Operation != FixedProcessOperation.CollectPins) ||
                (!bootstrap && request.Operation == FixedProcessOperation.CollectPins) ||
                (!bootstrap && !_catalog.SessionOperations.Contains(request.Operation)))
            {
                return null;
            }

            IReadOnlyList<FixedBindingPath> paths = bootstrap
                ? AllSessionAndBootstrapPaths()
                : _catalog.GetBindingPaths(request.Operation);
            Dictionary<string, FixedFileIdentity>? baseline = bootstrap
                ? _bootstrapIdentities
                : _sessionIdentities;
            List<IFixedFileIdentityLease> leases = [];
            try
            {
                Dictionary<string, FixedFileIdentity> observed = OpenAll(paths, leases);
                bool stableAgainstBaseline = baseline is null || (bootstrap
                    ? IdentityMapsMatch(baseline, observed)
                    : IdentitySubsetMatches(baseline, observed));
                if (!stableAgainstBaseline ||
                    leases.Any(static lease => !lease.ConfirmCurrent()))
                {
                    Poison();
                    DisposeAll(leases);
                    return null;
                }

                if (bootstrap && _bootstrapIdentities is null)
                {
                    _bootstrapIdentities = observed;
                }

                return new ControllerBindingLease(this, paths, observed, leases, bootstrap);
            }
            catch
            {
                Poison();
                DisposeAll(leases);
                return null;
            }
        }
    }

    internal bool Activate(
        string expectedPinSetSha256,
        ReadOnlySpan<byte> firstSample,
        ReadOnlySpan<byte> secondSample)
    {
        lock (_gate)
        {
            if (_poisoned || _active || _confirmedBootstrapLaunches != 2 ||
                _bootstrapIdentities is null)
            {
                Poison();
                return false;
            }

            try
            {
                VerifiedPinSet first = VerifiedPinSetParser.Parse(firstSample, expectedPinSetSha256);
                VerifiedPinSet second = VerifiedPinSetParser.Parse(secondSample, expectedPinSetSha256);
                try
                {
                    if (!first.Canonical.AsSpan().SequenceEqual(second.Canonical))
                    {
                        Poison();
                        return false;
                    }

                    List<IFixedFileIdentityLease> leases = [];
                    try
                    {
                        Dictionary<string, FixedFileIdentity> current = OpenAll(
                            AllSessionAndBootstrapPaths(),
                            leases);
                        if (!IdentityMapsMatch(_bootstrapIdentities, current) ||
                            leases.Any(static lease => !lease.ConfirmCurrent()) ||
                            !string.Equals(
                                ComputeReadinessToolPin(current),
                                first.ToolPins["readiness"],
                                StringComparison.Ordinal) ||
                            (_catalog.SessionOperations.Contains(
                                    FixedProcessOperation.DeleteDriverPackage) &&
                             !string.Equals(
                                 ComputePnpUtilToolPin(current),
                                 first.ToolPins["pnputil"],
                                 StringComparison.Ordinal)))
                        {
                            Poison();
                            return false;
                        }

                        _sessionIdentities = new Dictionary<string, FixedFileIdentity>(
                            current,
                            StringComparer.Ordinal);
                    }
                    finally
                    {
                        DisposeAll(leases);
                    }

                    ApprovedPinSetSha256 = first.PinSetSha256;
                    _active = true;
                    return true;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(first.Canonical);
                    CryptographicOperations.ZeroMemory(second.Canonical);
                }
            }
            catch
            {
                Poison();
                return false;
            }
        }
    }

    internal void Poison()
    {
        lock (_gate)
        {
            _active = false;
            _poisoned = true;
            ApprovedPinSetSha256 = null;
        }
    }

    private IReadOnlyList<FixedBindingPath> AllSessionAndBootstrapPaths()
    {
        Dictionary<string, FixedBindingPath> unique = new(StringComparer.Ordinal);
        foreach (FixedProcessOperation operation in _catalog.SessionOperations.Prepend(
                     FixedProcessOperation.CollectPins))
        {
            foreach (FixedBindingPath path in _catalog.GetBindingPaths(operation))
            {
                if (unique.TryGetValue(path.LogicalId, out FixedBindingPath? existing))
                {
                    if (!string.Equals(existing.Path, path.Path, StringComparison.Ordinal) ||
                        existing.Kind != path.Kind ||
                        !string.Equals(
                            existing.ExpectedMembershipSha256,
                            path.ExpectedMembershipSha256,
                            StringComparison.Ordinal))
                    {
                        throw new OperatorException(OperatorReason.ProcessRejected);
                    }
                }
                else
                {
                    unique.Add(path.LogicalId, path);
                }
            }
        }

        return unique.Values.OrderBy(static value => value.LogicalId, StringComparer.Ordinal).ToArray();
    }

    private Dictionary<string, FixedFileIdentity> OpenAll(
        IReadOnlyList<FixedBindingPath> paths,
        List<IFixedFileIdentityLease> leases)
    {
        Dictionary<string, FixedFileIdentity> result = new(StringComparer.Ordinal);
        foreach (FixedBindingPath path in paths.OrderBy(
                     static path => IsMembershipPath(path) ? 0 : 1)
                 .ThenBy(static path => path.Path, StringComparer.Ordinal)
                 .ThenBy(static path => path.LogicalId, StringComparer.Ordinal))
        {
            IFixedFileIdentityLease lease = _identities.OpenVerified(path);
            leases.Add(lease);
            if (!string.Equals(lease.Identity.LogicalId, path.LogicalId, StringComparison.Ordinal) ||
                !result.TryAdd(path.LogicalId, lease.Identity))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
        }

        return result;
    }

    private static bool IsMembershipPath(FixedBindingPath path) => path.Kind is
        FixedBindingPathKind.DirectoryMembership or
        FixedBindingPathKind.OutputDirectoryMembership or
        FixedBindingPathKind.ExactDirectoryMembership;

    private static bool LocationMatches(FixedProcessLocation actual, FixedProcessLocation expected) =>
        string.Equals(actual.FileName, expected.FileName, StringComparison.Ordinal) &&
        string.Equals(actual.WorkingDirectory, expected.WorkingDirectory, StringComparison.Ordinal) &&
        actual.Environment.Count == expected.Environment.Count &&
        actual.Environment.All(pair => expected.Environment.TryGetValue(
            pair.Key,
            out string? value) && string.Equals(pair.Value, value, StringComparison.Ordinal));

    private static bool IdentityMapsMatch(
        IReadOnlyDictionary<string, FixedFileIdentity> expected,
        IReadOnlyDictionary<string, FixedFileIdentity> actual) =>
        expected.Count == actual.Count && expected.All(pair =>
            actual.TryGetValue(pair.Key, out FixedFileIdentity? value) && pair.Value.Matches(value));

    private static bool IdentitySubsetMatches(
        IReadOnlyDictionary<string, FixedFileIdentity> fullBaseline,
        IReadOnlyDictionary<string, FixedFileIdentity> observedSubset) =>
        observedSubset.Count > 0 && observedSubset.All(pair =>
            fullBaseline.TryGetValue(pair.Key, out FixedFileIdentity? value) &&
            value.Matches(pair.Value));

    internal static string ComputeLoaderSearchToolPin(
        IReadOnlyDictionary<string, FixedFileIdentity> identities)
    {
        KeyValuePair<string, FixedFileIdentity>[] loader = identities
            .Where(static pair => pair.Key.StartsWith("loader/", StringComparison.Ordinal))
            .OrderBy(static pair => pair.Key, StringComparer.Ordinal)
            .ToArray();
        if (loader.Length == 0 || loader.Length > 512)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["components"] = loader.Select(static pair => new Dictionary<string, object?>
            {
                ["id"] = pair.Key,
                ["sha256"] = pair.Value.Sha256,
            }).ToArray(),
        });
        byte[] canonical = StrictJson.Canonicalize(payload);
        try
        {
            return DomainSeparatedSha256(
                "WVAC_X64_TOOL_CLOSURE_V1",
                "loaderSearch",
                canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    internal static string ComputePnpUtilToolPin(
        IReadOnlyDictionary<string, FixedFileIdentity> identities)
    {
        if (!identities.TryGetValue(
                "system/pnputil.exe",
                out FixedFileIdentity? identity) ||
            identity.Kind != FixedBindingPathKind.File ||
            !ContractPatterns.IsSha256(identity.Sha256))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return identity.Sha256;
    }

    internal static string ComputeReadinessToolPin(
        IReadOnlyDictionary<string, FixedFileIdentity> identities)
    {
        static string RequireFileSha256(
            IReadOnlyDictionary<string, FixedFileIdentity> values,
            string logicalId)
        {
            if (!values.TryGetValue(logicalId, out FixedFileIdentity? identity) ||
                identity.Kind != FixedBindingPathKind.File ||
                !ContractPatterns.IsSha256(identity.Sha256))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            return identity.Sha256;
        }

        string powerShellFacts;
        byte[] factsCanonical = StrictJson.Canonicalize(StrictJson.ToElement(
            new Dictionary<string, object?>
            {
                ["version"] = "5.1",
                ["architecture"] = "x64",
            }));
        try
        {
            powerShellFacts = DomainSeparatedSha256(
                "WVAC_X64_PIN_FACT_V1",
                "windows-powershell",
                factsCanonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(factsCanonical);
        }

        KeyValuePair<string, string>[] components =
        [
            new("source/tools/Get-WvacV1Readiness.ps1",
                RequireFileSha256(identities, "readiness/script")),
            new("system/bcdedit.exe",
                RequireFileSha256(identities, "readiness/bcdedit")),
            new("runtime/windows-powershell.exe",
                RequireFileSha256(identities, "loader/app/windows-powershell/file/0000")),
            new("runtime/windows-powershell-facts", powerShellFacts),
            new("runtime/loader-search-closure", ComputeLoaderSearchToolPin(identities)),
        ];
        JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["components"] = components
                .OrderBy(static pair => pair.Key, StringComparer.Ordinal)
                .Select(static pair => new Dictionary<string, object?>
                {
                    ["id"] = pair.Key,
                    ["sha256"] = pair.Value,
                }).ToArray(),
        });
        byte[] canonical = StrictJson.Canonicalize(payload);
        try
        {
            return DomainSeparatedSha256(
                "WVAC_X64_TOOL_CLOSURE_V1",
                "readiness",
                canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private static string DomainSeparatedSha256(
        string domainValue,
        string nameValue,
        ReadOnlySpan<byte> canonical)
    {
        byte[] domain = Encoding.UTF8.GetBytes(domainValue);
        byte[] name = Encoding.UTF8.GetBytes(nameValue);
        try
        {
            using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            hash.AppendData(domain);
            hash.AppendData([0]);
            hash.AppendData(name);
            hash.AppendData([0]);
            hash.AppendData(canonical);
            return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(domain);
            CryptographicOperations.ZeroMemory(name);
        }
    }

    private static void DisposeAll(IEnumerable<IFixedFileIdentityLease> leases)
    {
        foreach (IFixedFileIdentityLease lease in leases)
        {
            try
            {
                lease.Dispose();
            }
            catch
            {
            }
        }
    }

    private void CompleteLease(
        bool bootstrap,
        bool confirmed)
    {
        lock (_gate)
        {
            if (!confirmed)
            {
                Poison();
            }
            else if (bootstrap)
            {
                _confirmedBootstrapLaunches++;
                if (_confirmedBootstrapLaunches > 2)
                {
                    Poison();
                }
            }
        }
    }

    private bool ConfirmHeldAndReopened(
        IReadOnlyList<FixedBindingPath> paths,
        IReadOnlyDictionary<string, FixedFileIdentity> expected,
        IReadOnlyList<IFixedFileIdentityLease> held)
    {
        lock (_gate)
        {
            if (_poisoned || held.Any(static lease => !lease.ConfirmCurrent()))
            {
                Poison();
                return false;
            }

            List<IFixedFileIdentityLease> reopenedLeases = [];
            try
            {
                Dictionary<string, FixedFileIdentity> reopened = OpenAll(paths, reopenedLeases);
                bool stable = IdentityMapsMatch(expected, reopened) &&
                    reopenedLeases.All(static lease => lease.ConfirmCurrent()) &&
                    held.All(static lease => lease.ConfirmCurrent());
                if (!stable)
                {
                    Poison();
                }
                return stable && !_poisoned;
            }
            catch
            {
                Poison();
                return false;
            }
            finally
            {
                DisposeAll(reopenedLeases);
            }
        }
    }

    private sealed class ControllerBindingLease : IFixedProcessBindingLease
    {
        private readonly object _gate = new();
        private readonly PinBoundProcessBindingController _owner;
        private readonly IReadOnlyList<FixedBindingPath> _paths;
        private readonly IReadOnlyDictionary<string, FixedFileIdentity> _expected;
        private readonly IReadOnlyList<IFixedFileIdentityLease> _leases;
        private readonly bool _bootstrap;
        private readonly CancellationTokenSource _breakCancellation = new();
        private readonly TaskCompletionSource<bool> _break = new(
            TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly IReadOnlyList<CancellationTokenRegistration> _breakRegistrations;
        private bool _preConfirmationAttempted;
        private bool _preConfirmed;
        private bool _postConfirmed;
        private bool _breakContainmentReported;
        private bool _breakProcessTreeStopped;
        private bool _disposed;

        internal ControllerBindingLease(
            PinBoundProcessBindingController owner,
            IReadOnlyList<FixedBindingPath> paths,
            IReadOnlyDictionary<string, FixedFileIdentity> expected,
            IReadOnlyList<IFixedFileIdentityLease> leases,
            bool bootstrap)
        {
            _owner = owner;
            _paths = paths;
            _expected = expected;
            _leases = leases;
            _bootstrap = bootstrap;
            _breakRegistrations = leases
                .Where(static lease => lease.BreakCancellationToken.CanBeCanceled)
                .Select(lease => lease.BreakCancellationToken.UnsafeRegister(
                    static state => ((ControllerBindingLease)state!).ObserveBreak(),
                    this))
                .ToArray();
            if (leases.Any(static lease => lease.IsBreakRequested))
            {
                ObserveBreak();
            }
        }

        public Task BreakRequested => _break.Task;

        public CancellationToken BreakCancellationToken => _breakCancellation.Token;

        public bool ConfirmBeforeExecution()
        {
            lock (_gate)
            {
                if (_disposed || _preConfirmationAttempted || _postConfirmed ||
                    RefreshBreakState())
                {
                    _owner.Poison();
                    return false;
                }

                _preConfirmationAttempted = true;
                _preConfirmed = _owner.ConfirmHeldAndReopened(_paths, _expected, _leases);
                return _preConfirmed && !RefreshBreakState() && !_owner.IsPoisoned;
            }
        }

        public bool ConfirmAfterExecution()
        {
            lock (_gate)
            {
                if (_disposed || !_preConfirmed || _postConfirmed || RefreshBreakState())
                {
                    _owner.Poison();
                    return false;
                }

                _postConfirmed = true;
                bool stable = _owner.ConfirmHeldAndReopened(_paths, _expected, _leases) &&
                    !RefreshBreakState();
                _owner.CompleteLease(_bootstrap, stable);
                return stable && !_owner.IsPoisoned;
            }
        }

        public void ReportBreakContainment(bool processTreeStopped)
        {
            lock (_gate)
            {
                if (!RefreshBreakState())
                {
                    return;
                }
                _breakContainmentReported = true;
                _breakProcessTreeStopped = processTreeStopped;
                if (!processTreeStopped)
                {
                    _owner.Poison();
                }
            }
        }

        public void Dispose()
        {
            bool quarantine;
            lock (_gate)
            {
                if (_disposed)
                {
                    return;
                }

                _disposed = true;
                bool breakRequested = RefreshBreakState();
                if (!_postConfirmed || breakRequested)
                {
                    _owner.Poison();
                }
                quarantine = breakRequested &&
                    (!_breakContainmentReported || !_breakProcessTreeStopped);
            }
            foreach (CancellationTokenRegistration registration in _breakRegistrations)
            {
                registration.Dispose();
            }
            _breakCancellation.Dispose();
            if (quarantine)
            {
                lock (QuarantineGate)
                {
                    QuarantinedLeases.Add(_leases);
                }
                return;
            }
            DisposeAll(_leases);
        }

        private bool RefreshBreakState()
        {
            if (_break.Task.IsCompleted)
            {
                return true;
            }
            if (_leases.Any(static lease => lease.IsBreakRequested))
            {
                ObserveBreak();
            }
            return _break.Task.IsCompleted;
        }

        private void ObserveBreak()
        {
            _owner.Poison();
            _break.TrySetResult(true);
            try
            {
                _breakCancellation.Cancel();
            }
            catch
            {
            }
        }
    }
}

internal sealed class PinBoundProcessSession : IDisposable, IFirstSoundProcessSession
{
    private readonly object _gate = new();
    private readonly PinBoundProcessBindingController _controller;
    private readonly IFixedProcessRunner _runner;
    private byte[]? _firstPinSample;
    private byte[]? _secondPinSample;
    private bool _pinSamplesTransferred;
    private bool _disposed;

    internal PinBoundProcessSession(
        PinBoundProcessBindingController controller,
        IFixedProcessRunner runner,
        byte[] firstPinSample,
        byte[] secondPinSample)
    {
        ArgumentNullException.ThrowIfNull(controller);
        ArgumentNullException.ThrowIfNull(runner);
        ArgumentNullException.ThrowIfNull(firstPinSample);
        ArgumentNullException.ThrowIfNull(secondPinSample);
        if (!controller.IsActive || firstPinSample.Length == 0 || secondPinSample.Length == 0)
        {
            CryptographicOperations.ZeroMemory(firstPinSample);
            CryptographicOperations.ZeroMemory(secondPinSample);
            controller.Poison();
            throw new OperatorException(OperatorReason.PinGateFailed);
        }

        _controller = controller;
        _runner = runner;
        _firstPinSample = firstPinSample;
        _secondPinSample = secondPinSample;
    }

    internal string ApprovedPinSetSha256
    {
        get
        {
            lock (_gate)
            {
                if (_disposed)
                {
                    throw new OperatorException(OperatorReason.PinGateFailed);
                }

                return _controller.ApprovedPinSetSha256 ??
                    throw new OperatorException(OperatorReason.PinGateFailed);
            }
        }
    }

    internal (byte[] First, byte[] Second) TransferPinSamples()
    {
        lock (_gate)
        {
            if (_disposed || _pinSamplesTransferred || _firstPinSample is null ||
                _secondPinSample is null)
            {
                throw new OperatorException(OperatorReason.PinGateFailed);
            }

            byte[] first = _firstPinSample;
            byte[] second = _secondPinSample;
            _firstPinSample = null;
            _secondPinSample = null;
            _pinSamplesTransferred = true;
            return (first, second);
        }
    }

    internal ValueTask<ProcessExecutionResult> RunAsync(
        FixedProcessRequest request,
        CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (_disposed || !_pinSamplesTransferred || !_controller.IsActive ||
                request.Operation == FixedProcessOperation.CollectPins)
            {
                CryptographicOperations.ZeroMemory(request.Stdin);
                CryptographicOperations.ZeroMemory(request.Secret);
                return ValueTask.FromResult(Rejected());
            }
        }

        return _runner.RunAsync(request, cancellationToken);
    }

    ValueTask<ProcessExecutionResult> IFirstSoundProcessSession.RunAsync(
        FixedProcessRequest request,
        CancellationToken cancellationToken) => RunAsync(request, cancellationToken);

    internal ValueTask<ProcessExecutionResult> RunWithReadySignalAsync(
        FixedProcessRequest request,
        Action<ReadOnlyMemory<byte>> onFirstStdoutLine,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(onFirstStdoutLine);
        lock (_gate)
        {
            if (_disposed || !_pinSamplesTransferred || !_controller.IsActive ||
                request.Operation is not (
                    FixedProcessOperation.ChappyInstallObserver or
                    FixedProcessOperation.ChappyTrialObserver) ||
                _runner is not IFixedReadyProcessRunner readyRunner)
            {
                CryptographicOperations.ZeroMemory(request.Stdin);
                CryptographicOperations.ZeroMemory(request.Secret);
                return ValueTask.FromResult(Rejected());
            }

            return readyRunner.RunWithReadySignalAsync(
                request,
                onFirstStdoutLine,
                cancellationToken);
        }
    }

    public void Dispose()
    {
        byte[]? first;
        byte[]? second;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            first = _firstPinSample;
            second = _secondPinSample;
            _firstPinSample = null;
            _secondPinSample = null;
            _controller.Poison();
        }

        if (first is not null)
        {
            CryptographicOperations.ZeroMemory(first);
        }
        if (second is not null)
        {
            CryptographicOperations.ZeroMemory(second);
        }
    }

    private static ProcessExecutionResult Rejected() => new(
        ProcessExecutionStatus.Rejected,
        exitCode: null,
        stdout: [],
        stdoutBytes: 0,
        StrictJson.Sha256Hex([]),
        stderrBytes: 0,
        StrictJson.Sha256Hex([]),
        processMayBeAlive: false,
        exitDrainUncertain: false,
        processMayHaveRun: false);

    public override string ToString() => nameof(PinBoundProcessSession);
}

internal static class PinBoundProcessSessionFactory
{
    internal static async ValueTask<PinBoundProcessSession?> CreateAsync(
        string expectedPinSetSha256,
        PinBoundProcessBindingController controller,
        IFixedProcessRunner runner,
        CancellationToken cancellationToken)
    {
        if (!ContractPatterns.IsSha256(expectedPinSetSha256))
        {
            controller.Poison();
            return null;
        }

        byte[]? first = null;
        byte[]? second = null;
        try
        {
            first = await CollectAsync(expectedPinSetSha256, runner, cancellationToken)
                .ConfigureAwait(false);
            if (first is null)
            {
                controller.Poison();
                return null;
            }

            second = await CollectAsync(expectedPinSetSha256, runner, cancellationToken)
                .ConfigureAwait(false);
            if (second is null || !first.AsSpan().SequenceEqual(second) ||
                !controller.Activate(expectedPinSetSha256, first, second))
            {
                controller.Poison();
                return null;
            }

            PinBoundProcessSession session = new(controller, runner, first, second);
            first = null;
            second = null;
            return session;
        }
        catch
        {
            controller.Poison();
            throw;
        }
        finally
        {
            if (first is not null)
            {
                CryptographicOperations.ZeroMemory(first);
            }
            if (second is not null)
            {
                CryptographicOperations.ZeroMemory(second);
            }
        }
    }

    private static async ValueTask<byte[]?> CollectAsync(
        string expectedPinSetSha256,
        IFixedProcessRunner runner,
        CancellationToken cancellationToken)
    {
        using ProcessExecutionResult result = await runner.RunAsync(
            FixedProcessCatalog.CreateCollectPins(expectedPinSetSha256),
            cancellationToken).ConfigureAwait(false);
        if (result.Status != ProcessExecutionStatus.Completed || result.ExitCode != 0 ||
            result.StderrBytes != 0 || result.ProcessMayBeAlive || result.ExitDrainUncertain ||
            !result.ProcessMayHaveRun)
        {
            return null;
        }

        return result.Stdout.ToArray();
    }
}

internal sealed class WindowsFixedFileIdentityReader : IFixedFileIdentityReader
{
    private static readonly Task Never = Task.Delay(Timeout.InfiniteTimeSpan);
    private const string VersionMembershipDomain =
        "WVAC_DOTNET_VERSION_DIRECTORY_MEMBERSHIP_V1\0";
    private const string OutputMembershipDomain =
        "WVAC_FIXED_OUTPUT_DIRECTORY_MEMBERSHIP_V1\0";
    private const string ExactMembershipDomain =
        "WVAC_LOADER_DIRECTORY_MEMBERSHIP_V1\0";
    private const uint FileReadAttributes = 0x00000080;
    private const uint GenericRead = 0x80000000;
    private const uint OpenExisting = 3;
    private const uint FileAttributeDirectory = 0x00000010;
    private const uint FileAttributeReparsePoint = 0x00000400;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private readonly IDirectoryNamespaceLeaseFactory _namespaceLeases;

    internal WindowsFixedFileIdentityReader()
        : this(new WindowsDirectoryNamespaceLeaseFactory())
    {
    }

    internal WindowsFixedFileIdentityReader(IDirectoryNamespaceLeaseFactory namespaceLeases) =>
        _namespaceLeases = namespaceLeases ?? throw new ArgumentNullException(nameof(namespaceLeases));

    public IFixedFileIdentityLease OpenVerified(FixedBindingPath bindingPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        ValidateDosPath(bindingPath.Path);
        List<SafeFileHandle> handles = [];
        IDirectoryNamespaceLease? namespaceLease = null;
        try
        {
            foreach (string ancestor in EnumerateAncestors(bindingPath.Path, bindingPath.Kind))
            {
                SafeFileHandle ancestorHandle = OpenHandle(ancestor, directory: true);
                handles.Add(ancestorHandle);
                _ = Measure(
                    logicalId: "ancestor",
                    expectedPath: ancestor,
                    FixedBindingPathKind.Directory,
                    ancestorHandle);
            }

            bool directory = bindingPath.Kind != FixedBindingPathKind.File;
            SafeFileHandle leaf = OpenHandle(bindingPath.Path, directory);
            handles.Add(leaf);
            FixedFileIdentity initial = Measure(
                bindingPath.LogicalId,
                bindingPath.Path,
                bindingPath.Kind,
                leaf);
            if (IsMembershipKind(bindingPath.Kind))
            {
                namespaceLease = _namespaceLeases.Acquire(bindingPath.Path);
            }
            FixedFileIdentity identity = Measure(
                bindingPath.LogicalId,
                bindingPath.Path,
                bindingPath.Kind,
                leaf);
            if (!initial.Matches(identity) ||
                namespaceLease?.BreakRequested.IsCompleted == true)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            if ((bindingPath.Kind is FixedBindingPathKind.DirectoryMembership or
                    FixedBindingPathKind.OutputDirectoryMembership or
                    FixedBindingPathKind.ExactDirectoryMembership) &&
                !string.Equals(
                    identity.Sha256,
                    bindingPath.ExpectedMembershipSha256,
                    StringComparison.Ordinal))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            return new WindowsIdentityLease(
                this,
                bindingPath,
                handles,
                leaf,
                identity,
                namespaceLease);
        }
        catch
        {
            namespaceLease?.Dispose();
            DisposeHandles(handles);
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
    }

    private static bool IsMembershipKind(FixedBindingPathKind kind) => kind is
        FixedBindingPathKind.DirectoryMembership or
        FixedBindingPathKind.OutputDirectoryMembership or
        FixedBindingPathKind.ExactDirectoryMembership;

    private FixedFileIdentity Measure(
        string logicalId,
        string expectedPath,
        FixedBindingPathKind kind,
        SafeFileHandle handle)
    {
        if (handle.IsInvalid || handle.IsClosed ||
            NativeMethods.GetFileType(handle) != NativeMethods.FileTypeDisk ||
            !NativeMethods.GetFileInformationByHandle(handle, out ByHandleFileInformation info) ||
            (info.FileAttributes & FileAttributeReparsePoint) != 0 ||
            ((info.FileAttributes & FileAttributeDirectory) != 0) !=
                (kind != FixedBindingPathKind.File) ||
            !string.Equals(ReadFinalDosPath(handle), expectedPath, StringComparison.Ordinal))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        ulong fileIndex = ((ulong)info.FileIndexHigh << 32) | info.FileIndexLow;
        if (kind != FixedBindingPathKind.File)
        {
            return new FixedFileIdentity(
                logicalId,
                kind,
                info.VolumeSerialNumber,
                fileIndex,
                length: 0,
                lastWriteFileTime: 0,
                info.FileAttributes,
                kind switch
                {
                    FixedBindingPathKind.DirectoryMembership =>
                        ReadVersionDirectoryMembership(expectedPath).Sha256,
                    FixedBindingPathKind.OutputDirectoryMembership =>
                        ReadOutputDirectoryMembership(expectedPath).Sha256,
                    FixedBindingPathKind.ExactDirectoryMembership =>
                        ReadExactDirectoryMembership(expectedPath).Sha256,
                    _ => StrictJson.Sha256Hex([]),
                });
        }

        long length = checked(((long)info.FileSizeHigh << 32) | info.FileSizeLow);
        long lastWrite = ((long)info.LastWriteTime.HighDateTime << 32) |
            info.LastWriteTime.LowDateTime;
        return new FixedFileIdentity(
            logicalId,
            kind,
            info.VolumeSerialNumber,
            fileIndex,
            length,
            lastWrite,
            info.FileAttributes,
            HashHandle(handle, length));
    }

    private static string HashHandle(SafeFileHandle handle, long length)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[64 * 1024];
        try
        {
            long offset = 0;
            while (offset < length)
            {
                int wanted = checked((int)Math.Min(buffer.Length, length - offset));
                int read = RandomAccess.Read(handle, buffer.AsSpan(0, wanted), offset);
                if (read <= 0)
                {
                    throw new OperatorException(OperatorReason.ProcessRejected);
                }

                hash.AppendData(buffer, 0, read);
                offset += read;
            }

            if (offset != length)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    internal static string ComputeVersionDirectoryMembershipSha256(
        IEnumerable<string> versionDirectoryNames)
    {
        ArgumentNullException.ThrowIfNull(versionDirectoryNames);
        string[] names;
        try
        {
            names = versionDirectoryNames.ToArray();
        }
        catch
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        if (names.Length == 0 || names.Length > 512 || names.Any(static name =>
                string.IsNullOrEmpty(name) || name.Length > 128 || name.IndexOf('\0') >= 0 ||
                name.Contains('/') || name.Contains('\\') || !Version.TryParse(name, out _)) ||
            names.Distinct(StringComparer.OrdinalIgnoreCase).Count() != names.Length)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        Array.Sort(names, StringComparer.Ordinal);
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] domain = Encoding.UTF8.GetBytes(VersionMembershipDomain);
        byte[] length = new byte[4];
        try
        {
            hash.AppendData(domain);
            BinaryPrimitives.WriteInt32LittleEndian(length, names.Length);
            hash.AppendData(length);
            foreach (string name in names)
            {
                byte[] encoded = Encoding.UTF8.GetBytes(name);
                try
                {
                    BinaryPrimitives.WriteInt32LittleEndian(length, encoded.Length);
                    hash.AppendData(length);
                    hash.AppendData(encoded);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(encoded);
                }
            }
            return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(domain);
            CryptographicOperations.ZeroMemory(length);
        }
    }

    internal static (IReadOnlyList<string> Names, string Sha256)
        ReadVersionDirectoryMembership(string root)
    {
        try
        {
            DirectoryInfo directory = new(root);
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            FileSystemInfo[] entries = directory.GetFileSystemInfos();
            if (entries.Any(static entry =>
                    (entry.Attributes & (FileAttributes.Directory |
                        FileAttributes.ReparsePoint)) != FileAttributes.Directory))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            string[] names = entries.Select(static entry => entry.Name).ToArray();
            Array.Sort(names, StringComparer.Ordinal);
            return (Array.AsReadOnly(names), ComputeVersionDirectoryMembershipSha256(names));
        }
        catch (OperatorException)
        {
            throw;
        }
        catch
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
    }

    internal static string ComputeOutputDirectoryMembershipSha256(
        IEnumerable<string> outputEntryNames)
    {
        ArgumentNullException.ThrowIfNull(outputEntryNames);
        string[] names;
        try
        {
            names = outputEntryNames.ToArray();
        }
        catch
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        if (names.Length == 0 || names.Length > 512 || names.Any(static name =>
                string.IsNullOrEmpty(name) || name.Length > 255 || name is "." or ".." ||
                name.IndexOf('\0') >= 0 || name.Any(char.IsControl) || name.Contains('/') ||
                name.Contains('\\') || name.Contains(':') || name.IndexOfAny(
                    ['<', '>', '"', '|', '?', '*']) >= 0 || name.EndsWith(' ') ||
                name.EndsWith('.')) ||
            names.Distinct(StringComparer.OrdinalIgnoreCase).Count() != names.Length)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        Array.Sort(names, StringComparer.Ordinal);
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] domain = Encoding.UTF8.GetBytes(OutputMembershipDomain);
        byte[] length = new byte[4];
        try
        {
            hash.AppendData(domain);
            BinaryPrimitives.WriteInt32LittleEndian(length, names.Length);
            hash.AppendData(length);
            foreach (string name in names)
            {
                byte[] encoded = Encoding.UTF8.GetBytes(name);
                try
                {
                    BinaryPrimitives.WriteInt32LittleEndian(length, encoded.Length);
                    hash.AppendData(length);
                    hash.AppendData(encoded);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(encoded);
                }
            }
            return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(domain);
            CryptographicOperations.ZeroMemory(length);
        }
    }

    internal static (IReadOnlyList<string> Names, string Sha256)
        ReadOutputDirectoryMembership(string root)
    {
        try
        {
            DirectoryInfo directory = new(root);
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            FileSystemInfo[] entries = directory.GetFileSystemInfos();
            if (entries.Any(static entry => entry is not FileInfo ||
                    (entry.Attributes & FileAttributes.ReparsePoint) != 0))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            string[] names = entries.Select(static entry => entry.Name).ToArray();
            Array.Sort(names, StringComparer.Ordinal);
            return (Array.AsReadOnly(names), ComputeOutputDirectoryMembershipSha256(names));
        }
        catch (OperatorException)
        {
            throw;
        }
        catch
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
    }

    internal static string ComputeExactDirectoryMembershipSha256(
        IEnumerable<(string Name, bool Directory)> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        (string Name, bool Directory)[] values;
        try
        {
            values = entries.ToArray();
        }
        catch
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        if (values.Length == 0 || values.Length > 512 || values.Any(static entry =>
                string.IsNullOrEmpty(entry.Name) || entry.Name.Length > 255 ||
                entry.Name is "." or ".." || entry.Name.IndexOf('\0') >= 0 ||
                entry.Name.Any(char.IsControl) || entry.Name.Contains('/') ||
                entry.Name.Contains('\\') || entry.Name.Contains(':') ||
                entry.Name.IndexOfAny(['<', '>', '"', '|', '?', '*']) >= 0 ||
                entry.Name.EndsWith(' ') || entry.Name.EndsWith('.')) ||
            values.Select(static entry => entry.Name)
                .Distinct(StringComparer.OrdinalIgnoreCase).Count() != values.Length)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        Array.Sort(values, static (left, right) =>
            StringComparer.Ordinal.Compare(left.Name, right.Name));
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] domain = Encoding.UTF8.GetBytes(ExactMembershipDomain);
        byte[] length = new byte[4];
        try
        {
            hash.AppendData(domain);
            BinaryPrimitives.WriteInt32LittleEndian(length, values.Length);
            hash.AppendData(length);
            foreach ((string name, bool directory) in values)
            {
                hash.AppendData([directory ? (byte)2 : (byte)1]);
                byte[] encoded = Encoding.UTF8.GetBytes(name);
                try
                {
                    BinaryPrimitives.WriteInt32LittleEndian(length, encoded.Length);
                    hash.AppendData(length);
                    hash.AppendData(encoded);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(encoded);
                }
            }
            return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(domain);
            CryptographicOperations.ZeroMemory(length);
        }
    }

    // Separate current-custody empty namespace domain; the historical non-empty codec is unchanged.
    internal static string ReadWitnessedNamespaceSha256(string root)
    {
        var directory = new DirectoryInfo(root);
        if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new OperatorException(OperatorReason.ProcessRejected);
        return directory.GetFileSystemInfos().Length == 0
            ? StrictJson.Sha256Hex(Encoding.UTF8.GetBytes("WVAC_WITNESSED_EMPTY_NAMESPACE_V1\0"))
            : ReadExactDirectoryMembership(root).Sha256;
    }

    internal static (IReadOnlyList<(string Name, bool Directory)> Entries, string Sha256)
        ReadExactDirectoryMembership(string root)
    {
        try
        {
            DirectoryInfo directory = new(root);
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            FileSystemInfo[] entries = directory.GetFileSystemInfos();
            if (entries.Any(static entry =>
                    (entry.Attributes & FileAttributes.ReparsePoint) != 0 ||
                    entry is not FileInfo and not DirectoryInfo))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            (string Name, bool Directory)[] values = entries.Select(static entry =>
                    (entry.Name, entry is DirectoryInfo))
                .OrderBy(static entry => entry.Name, StringComparer.Ordinal)
                .ToArray();
            return (
                Array.AsReadOnly(values),
                ComputeExactDirectoryMembershipSha256(values));
        }
        catch (OperatorException)
        {
            throw;
        }
        catch
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
    }

    private static SafeFileHandle OpenHandle(string path, bool directory)
    {
        SafeFileHandle result = NativeMethods.CreateFileW(
            path,
            directory ? FileReadAttributes : GenericRead | FileReadAttributes,
            FileShare.Read,
            IntPtr.Zero,
            OpenExisting,
            FileFlagOpenReparsePoint | (directory ? FileFlagBackupSemantics : 0),
            IntPtr.Zero);
        if (result.IsInvalid)
        {
            result.Dispose();
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return result;
    }

    private static string ReadFinalDosPath(SafeFileHandle handle)
    {
        char[] buffer = new char[512];
        try
        {
            while (true)
            {
                uint length = NativeMethods.GetFinalPathNameByHandleW(
                    handle,
                    buffer,
                    checked((uint)buffer.Length),
                    0);
                if (length == 0 || length > 32_767)
                {
                    throw new OperatorException(OperatorReason.ProcessRejected);
                }
                if (length < buffer.Length)
                {
                    string value = new(buffer, 0, checked((int)length));
                    return value.StartsWith(@"\\?\UNC\", StringComparison.Ordinal)
                        ? @"\\" + value[8..]
                        : value.StartsWith(@"\\?\", StringComparison.Ordinal)
                            ? value[4..]
                            : value;
                }

                buffer = new char[checked((int)length + 1)];
            }
        }
        finally
        {
            Array.Clear(buffer);
        }
    }

    private static void ValidateDosPath(string path)
    {
        if (string.IsNullOrEmpty(path) || path.Length > 32_000 ||
            path.IndexOf('\0') >= 0 || path.Contains('/') ||
            path.StartsWith(@"\\", StringComparison.Ordinal) ||
            path.StartsWith(@"\\?\", StringComparison.Ordinal) ||
            path.StartsWith(@"\\.\", StringComparison.Ordinal) ||
            path.Length < 3 || !char.IsAsciiLetter(path[0]) || path[1] != ':' ||
            path[2] != '\\' || path.AsSpan(3).IndexOf(':') >= 0 ||
            !string.Equals(Path.GetFullPath(path), path, StringComparison.Ordinal) ||
            path.EndsWith(' ') || path.EndsWith('.'))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
    }

    private static IEnumerable<string> EnumerateAncestors(
        string path,
        FixedBindingPathKind kind)
    {
        string? parent = kind != FixedBindingPathKind.File
            ? Directory.GetParent(path)?.FullName
            : Path.GetDirectoryName(path);
        Stack<string> result = new();
        while (!string.IsNullOrEmpty(parent) &&
            !string.Equals(parent, Path.GetPathRoot(parent), StringComparison.Ordinal))
        {
            result.Push(parent);
            parent = Directory.GetParent(parent)?.FullName;
        }

        return result;
    }

    private static void DisposeHandles(IEnumerable<SafeFileHandle> handles)
    {
        foreach (SafeFileHandle handle in handles)
        {
            try
            {
                handle.Dispose();
            }
            catch
            {
            }
        }
    }

    private sealed class WindowsIdentityLease : IFixedFileContentLease
    {
        private readonly WindowsFixedFileIdentityReader _owner;
        private readonly FixedBindingPath _bindingPath;
        private readonly IReadOnlyList<SafeFileHandle> _handles;
        private readonly SafeFileHandle _leaf;
        private readonly IDirectoryNamespaceLease? _namespaceLease;
        private bool _disposed;

        internal WindowsIdentityLease(
            WindowsFixedFileIdentityReader owner,
            FixedBindingPath bindingPath,
            IReadOnlyList<SafeFileHandle> handles,
            SafeFileHandle leaf,
            FixedFileIdentity identity,
            IDirectoryNamespaceLease? namespaceLease)
        {
            _owner = owner;
            _bindingPath = bindingPath;
            _handles = handles;
            _leaf = leaf;
            _namespaceLease = namespaceLease;
            Identity = identity;
        }

        public FixedFileIdentity Identity { get; }

        public Task BreakRequested => _namespaceLease?.BreakRequested ?? Never;

        public NamespaceCompletionObservation? NamespaceCompletion => _namespaceLease?.Completion;

        public CancellationToken BreakCancellationToken =>
            _namespaceLease?.BreakCancellationToken ?? CancellationToken.None;

        public bool IsBreakRequested => _namespaceLease?.IsBreakRequested == true;

        public byte[] ReadVerifiedFileBytes(int maximumBytes)
        {
            if (maximumBytes is < 1 or > 32 * 1024 * 1024 ||
                Identity.Kind != FixedBindingPathKind.File || Identity.Length is < 1 ||
                Identity.Length > maximumBytes || !ConfirmCurrent())
                throw new OperatorException(OperatorReason.ProcessRejected);
            byte[] bytes = new byte[checked((int)Identity.Length)];
            try
            {
                int offset = 0;
                while (offset < bytes.Length)
                {
                    int read = RandomAccess.Read(_leaf, bytes.AsSpan(offset), offset);
                    if (read <= 0) throw new OperatorException(OperatorReason.ProcessRejected);
                    offset += read;
                }
                if (StrictJson.Sha256Hex(bytes) != Identity.Sha256 || !ConfirmCurrent())
                    throw new OperatorException(OperatorReason.ProcessRejected);
                return bytes;
            }
            catch { CryptographicOperations.ZeroMemory(bytes); throw; }
        }

        public bool ConfirmCurrent()
        {
            if (_disposed || IsBreakRequested)
            {
                return false;
            }

            try
            {
                FixedFileIdentity held = _owner.Measure(
                    _bindingPath.LogicalId,
                    _bindingPath.Path,
                    _bindingPath.Kind,
                    _leaf);
                if (!Identity.Matches(held))
                {
                    return false;
                }

                using IFixedFileIdentityLease reopened = _owner.OpenVerified(_bindingPath);
                return Identity.Matches(reopened.Identity) && !IsBreakRequested;
            }
            catch
            {
                return false;
            }
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            _namespaceLease?.Dispose();
            DisposeHandles(_handles);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        internal uint LowDateTime;
        internal uint HighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        internal uint FileAttributes;
        internal FileTime CreationTime;
        internal FileTime LastAccessTime;
        internal FileTime LastWriteTime;
        internal uint VolumeSerialNumber;
        internal uint FileSizeHigh;
        internal uint FileSizeLow;
        internal uint NumberOfLinks;
        internal uint FileIndexHigh;
        internal uint FileIndexLow;
    }

    private static class NativeMethods
    {
        internal const uint FileTypeDisk = 0x0001;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern SafeFileHandle CreateFileW(
            string fileName,
            uint desiredAccess,
            FileShare shareMode,
            IntPtr securityAttributes,
            uint creationDisposition,
            uint flagsAndAttributes,
            IntPtr templateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern uint GetFileType(SafeFileHandle file);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetFileInformationByHandle(
            SafeFileHandle file,
            out ByHandleFileInformation information);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint GetFinalPathNameByHandleW(
            SafeFileHandle file,
            [Out] char[] filePath,
            uint filePathLength,
            uint flags);
    }
}

internal sealed class WindowsDirectoryNamespaceLeaseFactory : IDirectoryNamespaceLeaseFactory
{
    public IDirectoryNamespaceLease Acquire(string path) =>
        WindowsDirectoryNamespaceLease.Acquire(path);
}

internal sealed class WindowsDirectoryNamespaceLease : IDirectoryNamespaceLease
{
    private const uint FileReadAttributes = 0x00000080;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileFlagOverlapped = 0x40000000;
    private const uint FsctlRequestOplock = 0x00090240;
    private const uint OplockLevelCacheRead = 0x00000001;
    private const uint OplockLevelCacheHandle = 0x00000002;
    private const uint RequestFlagRequest = 0x00000001;
    private const uint RequestFlagCompleteAckOnClose = 0x00000004;
    private const int ErrorIoPending = 997;
    private static readonly object RetainedGate = new();
    private static readonly List<WindowsDirectoryNamespaceLease> RetainedCleanup = [];

    private readonly object _gate = new();
    private readonly SafeFileHandle _directory;
    private readonly EventWaitHandle _completionEvent;
    private readonly IntPtr _input;
    private readonly IntPtr _output;
    private readonly IntPtr _overlapped;
    private readonly NamespaceBreakPublisher _publisher;
    private readonly INamespaceCompletionProbe _completionProbe;
    private RegisteredWaitHandle? _registeredWait;
    private bool _disposing;
    private bool _disposed;
    private bool _ioPending;

    private WindowsDirectoryNamespaceLease(
        SafeFileHandle directory,
        EventWaitHandle completionEvent,
        IntPtr input,
        IntPtr output,
        IntPtr overlapped,
        NamespaceBreakPublisher publisher,
        INamespaceCompletionProbe completionProbe)
    {
        _directory = directory;
        _completionEvent = completionEvent;
        _input = input;
        _output = output;
        _overlapped = overlapped;
        _publisher = publisher;
        _completionProbe = completionProbe;
    }

    private void RegisterCompletionWait()
    {
        _registeredWait = ThreadPool.RegisterWaitForSingleObject(
            _completionEvent,
            static (state, _) => ((WindowsDirectoryNamespaceLease)state!).ObserveBreak(),
            this,
            Timeout.InfiniteTimeSpan,
            executeOnlyOnce: true);
    }

    public Task BreakRequested => _publisher.BreakRequested;

    public CancellationToken BreakCancellationToken => _publisher.BreakCancellationToken;

    public NamespaceCompletionObservation? Completion => _publisher.Completion;

    public bool IsBreakRequested
    {
        get
        {
            if (_publisher.BreakRequested.IsCompleted)
            {
                return true;
            }
            bool signaled;
            lock (_gate)
            {
                signaled = !_disposing && !_disposed && _completionEvent.WaitOne(0);
            }
            if (signaled)
            {
                ObserveBreak();
            }
            return _publisher.BreakRequested.IsCompleted;
        }
    }

    internal static WindowsDirectoryNamespaceLease Acquire(string path)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrEmpty(path) ||
            !Path.IsPathFullyQualified(path) || path.IndexOf('\0') >= 0)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        SafeFileHandle? directory = null;
        EventWaitHandle? completionEvent = null;
        IntPtr input = IntPtr.Zero;
        IntPtr output = IntPtr.Zero;
        IntPtr overlapped = IntPtr.Zero;
        NamespaceBreakPublisher? publisher = new(); // Allocate managed state before any pending I/O.
        WindowsDirectoryNamespaceLease? owned = null;
        try
        {
            directory = NativeMethods.CreateFileW(
                path,
                FileReadAttributes,
                FileShare.Read | FileShare.Write | FileShare.Delete,
                IntPtr.Zero,
                OpenExisting,
                FileFlagBackupSemantics | FileFlagOpenReparsePoint | FileFlagOverlapped,
                IntPtr.Zero);
            if (directory.IsInvalid)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }

            completionEvent = new EventWaitHandle(false, EventResetMode.ManualReset);
            input = Marshal.AllocHGlobal(Marshal.SizeOf<RequestOplockInput>());
            output = Marshal.AllocHGlobal(Marshal.SizeOf<RequestOplockOutput>());
            overlapped = Marshal.AllocHGlobal(Marshal.SizeOf<NativeOverlappedBuffer>());
            Zero(input, Marshal.SizeOf<RequestOplockInput>());
            Zero(output, Marshal.SizeOf<RequestOplockOutput>());
            Zero(overlapped, Marshal.SizeOf<NativeOverlappedBuffer>());
            Marshal.StructureToPtr(new RequestOplockInput
            {
                StructureVersion = 1,
                StructureLength = checked((ushort)Marshal.SizeOf<RequestOplockInput>()),
                RequestedOplockLevel = OplockLevelCacheRead | OplockLevelCacheHandle,
                Flags = RequestFlagRequest | RequestFlagCompleteAckOnClose,
            }, input, fDeleteOld: false);
            Marshal.StructureToPtr(new RequestOplockOutput
            {
                StructureVersion = 1,
                StructureLength = checked((ushort)Marshal.SizeOf<RequestOplockOutput>()),
            }, output, fDeleteOld: false);
            Marshal.StructureToPtr(new NativeOverlappedBuffer
            {
                EventHandle = completionEvent.SafeWaitHandle.DangerousGetHandle(),
            }, overlapped, fDeleteOld: false);

            INamespaceCompletionProbe completionProbe = new NativeCompletionProbe(directory, output, overlapped);
            // Own buffers before issuing I/O. Registration failure must drain or retain them,
            // rather than freeing memory that Windows may still be writing.
            owned = new(directory, completionEvent, input, output, overlapped, publisher, completionProbe);
            directory = null;
            completionEvent = null;
            input = output = overlapped = IntPtr.Zero;
            publisher = null;
            owned._ioPending = true; // Conservative if the native invocation itself throws.
            bool completed = NativeMethods.DeviceIoControl(
                owned._directory,
                FsctlRequestOplock,
                owned._input,
                checked((uint)Marshal.SizeOf<RequestOplockInput>()),
                owned._output,
                checked((uint)Marshal.SizeOf<RequestOplockOutput>()),
                IntPtr.Zero,
                owned._overlapped);
            int error = completed ? 0 : Marshal.GetLastWin32Error();
            owned._ioPending = !completed && error == ErrorIoPending;
            if (!owned._ioPending)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }

            owned.RegisterCompletionWait();
            WindowsDirectoryNamespaceLease result = owned;
            owned = null;
            return result;
        }
        catch (OperatorException)
        {
            throw;
        }
        catch
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        finally
        {
            owned?.Dispose();
            directory?.Dispose();
            completionEvent?.Dispose();
            Free(input);
            Free(output);
            Free(overlapped);
            publisher?.DisposeToken();
        }
    }

    private void ObserveBreak()
    {
        bool notify = false;
        try
        {
            lock (_gate)
            {
                if (_disposing || _disposed) return;
                notify = true;
                _publisher.Observe(_completionProbe);
            }
        }
        finally { if (notify) _publisher.Notify(); }
    }

    private sealed class NativeCompletionProbe(SafeFileHandle directory, IntPtr output,
        IntPtr overlapped) : INamespaceCompletionProbe
    {
        public NamespaceCompletionObservation Capture()
        {
            bool succeeded = NativeMethods.GetOverlappedResult(directory, overlapped, out uint bytes, wait: false);
            int? error = succeeded ? null : Marshal.GetLastWin32Error();
            int capacity = Marshal.SizeOf<RequestOplockOutput>();
            NamespaceOplockOutput? value = null;
            // Never inspect incomplete/failed I/O output, including preinitialized headers.
            if (succeeded && bytes == (uint)capacity)
            {
                var native = Marshal.PtrToStructure<RequestOplockOutput>(output);
                value = new(native.StructureVersion, native.StructureLength, native.OriginalOplockLevel,
                    native.NewOplockLevel, native.Flags, native.AccessMode, native.ShareMode);
            }
            return NamespaceCompletionObservation.FromResult(succeeded, error, bytes, capacity, value);
        }
    }

    public void Dispose()
    {
        RegisteredWaitHandle? registered;
        lock (_gate)
        {
            if (_disposing || _disposed)
            {
                return;
            }
            _disposing = true;
            registered = _registeredWait;
            _registeredWait = null;
        }

        _directory.Dispose();
        using ManualResetEvent callbacksDrained = new(false);
        bool unregistered = registered is null || registered.Unregister(callbacksDrained);
        bool callbackComplete = registered is null ||
            (unregistered && callbacksDrained.WaitOne(TimeSpan.FromSeconds(5)));
        bool ioComplete = !_ioPending || _completionEvent.WaitOne(TimeSpan.FromSeconds(5));
        lock (_gate)
        {
            _disposed = callbackComplete && ioComplete;
        }
        if (!_disposed)
        {
            lock (RetainedGate)
            {
                RetainedCleanup.Add(this);
            }
            return;
        }

        _completionEvent.Dispose();
        _publisher.DisposeToken();
        Free(_input);
        Free(_output);
        Free(_overlapped);
    }

    private static void Zero(IntPtr value, int length)
    {
        byte[] zeros = new byte[length];
        Marshal.Copy(zeros, 0, value, zeros.Length);
    }

    private static void Free(IntPtr value)
    {
        if (value != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(value);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RequestOplockInput
    {
        internal ushort StructureVersion;
        internal ushort StructureLength;
        internal uint RequestedOplockLevel;
        internal uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RequestOplockOutput
    {
        internal ushort StructureVersion;
        internal ushort StructureLength;
        internal uint OriginalOplockLevel;
        internal uint NewOplockLevel;
        internal uint Flags;
        internal uint AccessMode;
        internal ushort ShareMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeOverlappedBuffer
    {
        internal UIntPtr Internal;
        internal UIntPtr InternalHigh;
        internal uint Offset;
        internal uint OffsetHigh;
        internal IntPtr EventHandle;
    }

    private static class NativeMethods
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern SafeFileHandle CreateFileW(
            string fileName,
            uint desiredAccess,
            FileShare shareMode,
            IntPtr securityAttributes,
            uint creationDisposition,
            uint flagsAndAttributes,
            IntPtr templateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool DeviceIoControl(
            SafeFileHandle device,
            uint ioControlCode,
            IntPtr inputBuffer,
            uint inputBufferSize,
            IntPtr outputBuffer,
            uint outputBufferSize,
            IntPtr bytesReturned,
            IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetOverlappedResult(
            SafeFileHandle file,
            IntPtr overlapped,
            out uint bytesTransferred,
            [MarshalAs(UnmanagedType.Bool)] bool wait);
    }
}

internal sealed class ProductionFixedProcessBindingCatalog : IFixedProcessBindingCatalog
{
    private const string TargetFramework = "net10.0-windows10.0.26100.0";
    private static readonly string[] LiveOutputNames =
    [
        "Microsoft.Windows.SDK.NET.dll", "NAudio.Core.dll", "NAudio.Wasapi.dll",
        "WinRT.Runtime.dll", "Wvac.LiveAudio.deps.json", "Wvac.LiveAudio.dll",
        "Wvac.LiveAudio.exe", "Wvac.LiveAudio.pdb", "Wvac.LiveAudio.runtimeconfig.json",
    ];
    private static readonly string[] ReceiptOutputNames =
    [
        "Microsoft.Windows.SDK.NET.dll", "WinRT.Runtime.dll",
        "Wvac.ProtectedReceipts.deps.json", "Wvac.ProtectedReceipts.dll",
        "Wvac.ProtectedReceipts.exe", "Wvac.ProtectedReceipts.pdb",
        "Wvac.ProtectedReceipts.runtimeconfig.json",
    ];
    private static readonly string[] OperatorOutputNames =
    [
        "Microsoft.Windows.SDK.NET.dll", "WinRT.Runtime.dll",
        "Wvac.ProofOperator.deps.json", "Wvac.ProofOperator.dll",
        "Wvac.ProofOperator.exe", "Wvac.ProofOperator.pdb",
        "Wvac.ProofOperator.runtimeconfig.json", "Wvac.ProtectedReceipts.deps.json",
        "Wvac.ProtectedReceipts.dll", "Wvac.ProtectedReceipts.exe",
        "Wvac.ProtectedReceipts.pdb", "Wvac.ProtectedReceipts.runtimeconfig.json",
    ];
    private static readonly FixedProcessOperation[] SessionOperationValues =
    [
        FixedProcessOperation.CollectReadiness,
        FixedProcessOperation.CollectPrivateSecurityReadback,
        FixedProcessOperation.AddRootDevice,
        FixedProcessOperation.AddDriverPackage,
        FixedProcessOperation.DeleteDriverPackage,
        FixedProcessOperation.SignRunCopySys,
        FixedProcessOperation.RegenerateRunCopyCatalog,
        FixedProcessOperation.SignRunCopyCatalog,
        FixedProcessOperation.VerifyRunCopySysSignature,
        FixedProcessOperation.VerifyRunCopyCatalogSignature,
        FixedProcessOperation.VerifyRunCopySysCatalogMembership,
        FixedProcessOperation.VerifyRunCopyInfCatalogMembership,
        FixedProcessOperation.EnableTestSigning,
        FixedProcessOperation.RestoreTestSigningAbsent,
        FixedProcessOperation.RestoreTestSigningExplicitOff,
        FixedProcessOperation.SuspendBitLockerSystemVolume,
        FixedProcessOperation.ResumeBitLockerSystemVolume,
        FixedProcessOperation.ProtectedReceiptsRootAbsent,
        FixedProcessOperation.ProtectedReceiptsSelftest,
        FixedProcessOperation.LiveAudioSnapshotDigest,
        FixedProcessOperation.LiveAudioAttestedProbe,
        FixedProcessOperation.LiveAudioTrialVerify,
        FixedProcessOperation.LiveAudioFirstSound,
        FixedProcessOperation.LiveAudioProbe,
        FixedProcessOperation.LiveAudioTargetAbsentAttestorSmoke,
        FixedProcessOperation.LiveAudioOrdinaryAudioSmoke,
        FixedProcessOperation.LiveAudioSelftest,
        FixedProcessOperation.ChappyObserverPreflight,
        FixedProcessOperation.ChappyInstallObserver,
        FixedProcessOperation.ChappyTrialObserver,
    ];
    private static readonly string[] RequiredReadinessLogicalIds =
    [
        "readiness/bcdedit", "readiness/cmd", "readiness/devgen", "readiness/inf2cat",
        "readiness/package-cat", "readiness/package-inf", "readiness/package-sys",
        "readiness/pnputil", "readiness/powershell", "readiness/script",
        "readiness/signtool", "readiness/bitlocker-format",
        "readiness/bitlocker-manifest", "readiness/bitlocker-module",
        "readiness/bitlocker-structures", "readiness/bitlocker-localized-data",
    ];

    private readonly string _wvacRoot;
    private readonly string _observerRoot;
    private readonly string _powershell;
    private readonly string _node;
    private readonly string _csc;
    private readonly string _systemDirectory;
    private readonly string _systemRoot;
    private readonly string _cmd;
    private readonly string _pnputil;
    private readonly string _bcdedit;
    private readonly string _userProfile;
    private readonly string _appData;
    private readonly string _localAppData;
    private readonly string _programData;
    private readonly string _temp;
    private readonly string _dotnetRoot;
    private readonly string _receiptsOutput;
    private readonly string _liveOutput;
    private readonly string _operatorOutput;
    private readonly IReadOnlyDictionary<FixedProcessOperation, IReadOnlyList<FixedBindingPath>> _paths;

    private ProductionFixedProcessBindingCatalog(
        string wvacRoot,
        string observerRoot,
        string powershell,
        string node,
        string csc,
        string dotnetRoot,
        string receiptsOutput,
        string liveOutput,
        string operatorOutput)
    {
        _wvacRoot = wvacRoot;
        _observerRoot = observerRoot;
        _powershell = powershell;
        _node = node;
        _csc = csc;
        _systemDirectory = ExactFullPath(Environment.SystemDirectory);
        _systemRoot = ExactFullPath(Directory.GetParent(_systemDirectory)?.FullName ??
            throw new OperatorException(OperatorReason.ProcessRejected));
        _cmd = Combine(_systemDirectory, "cmd.exe");
        _pnputil = Combine(_systemDirectory, "pnputil.exe");
        _bcdedit = Combine(_systemDirectory, "bcdedit.exe");
        _userProfile = ExactFullPath(Environment.GetFolderPath(
            Environment.SpecialFolder.UserProfile));
        _appData = ExactFullPath(Environment.GetFolderPath(
            Environment.SpecialFolder.ApplicationData));
        _localAppData = ExactFullPath(Environment.GetFolderPath(
            Environment.SpecialFolder.LocalApplicationData));
        _programData = ExactFullPath(Environment.GetFolderPath(
            Environment.SpecialFolder.CommonApplicationData));
        _temp = Combine(_localAppData, "Temp");
        _dotnetRoot = dotnetRoot;
        _receiptsOutput = receiptsOutput;
        _liveOutput = liveOutput;
        _operatorOutput = operatorOutput;
        RequireExactDirectoryEntries(_liveOutput, LiveOutputNames);
        RequireExactDirectoryEntries(_receiptsOutput, ReceiptOutputNames);
        RequireExactDirectoryEntries(_operatorOutput, OperatorOutputNames);
        _paths = BuildPathCatalog();
    }

    internal static ProductionFixedProcessBindingCatalog CreateFromRunningAssembly()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        string output = TrimDirectory(AppContext.BaseDirectory);
        DirectoryInfo? root = new(output);
        for (int index = 0; index < 7; index++)
        {
            root = root.Parent;
            if (root is null)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
        }

        string wvacRoot = ExactFullPath(root.FullName);
        string expectedOutput = Combine(
            wvacRoot,
            "tests", "live", "Wvac.ProofOperator", "bin", "Release", TargetFramework,
            "win-x64");
        if (!string.Equals(output, expectedOutput, StringComparison.Ordinal))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        DirectoryInfo? development = root.Parent;
        if (development is null)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        string programFiles = ExactFullPath(Environment.GetFolderPath(
            Environment.SpecialFolder.ProgramFiles));
        string systemDirectory = ExactFullPath(Environment.SystemDirectory);
        string systemRoot = ExactFullPath(Directory.GetParent(systemDirectory)?.FullName ??
            throw new OperatorException(OperatorReason.ProcessRejected));
        string observerRoot = Combine(development.FullName, "meeting-copilot");
        return new ProductionFixedProcessBindingCatalog(
            wvacRoot,
            observerRoot,
            Combine(systemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
            Combine(programFiles, "nodejs", "node.exe"),
            Combine(systemRoot, "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe"),
            Combine(programFiles, "dotnet"),
            Combine(wvacRoot, "tests", "live", "Wvac.ProtectedReceipts", "bin", "Release",
                TargetFramework, "win-x64"),
            Combine(wvacRoot, "tests", "live", "Wvac.LiveAudio", "bin", "Release",
                TargetFramework, "win-x64"),
            output);
    }

    public IReadOnlyList<FixedProcessOperation> SessionOperations => SessionOperationValues;

    internal static bool IsProductionSessionOperation(FixedProcessOperation operation) =>
        SessionOperationValues.Contains(operation);

    internal static IReadOnlyList<string> RequiredReadinessLogicalIdsForSelfTest =>
        Array.AsReadOnly(RequiredReadinessLogicalIds);

    public FixedProcessLocation Resolve(
        FixedProcessOperation operation,
        FixedExecutable executable)
    {
        FixedExecutable expected = ExpectedExecutable(operation);
        if (executable != expected || operation is FixedProcessOperation.NativeSmokeRoundTrip or
            FixedProcessOperation.NativeSmokeTimeout or FixedProcessOperation.NativeSmokeCancellation)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        string fileName = executable switch
        {
            FixedExecutable.WindowsPowerShell => _powershell,
            FixedExecutable.Node => _node,
            FixedExecutable.ProtectedReceipts => Combine(
                _receiptsOutput,
                "Wvac.ProtectedReceipts.exe"),
            FixedExecutable.LiveAudio => Combine(_liveOutput, "Wvac.LiveAudio.exe"),
            FixedExecutable.DevGen => Combine(
                _wvacRoot, "packages", "Microsoft.Windows.WDK.x64.10.0.26100.6584",
                "c", "tools", "10.0.26100.0", "x64", "devgen.exe"),
            FixedExecutable.PnpUtil => _pnputil,
            FixedExecutable.BcdEdit => _bcdedit,
            FixedExecutable.Inf2Cat => Combine(
                _wvacRoot, "packages", "Microsoft.Windows.WDK.x64.10.0.26100.6584",
                "c", "bin", "10.0.26100.0", "x86", "Inf2Cat.exe"),
            FixedExecutable.SignTool => Combine(
                _wvacRoot, "packages", "Microsoft.Windows.SDK.CPP.10.0.26100.6584",
                "c", "bin", "10.0.26100.0", "x64", "signtool.exe"),
            _ => throw new OperatorException(OperatorReason.ProcessRejected),
        };
        string workingDirectory = operation is FixedProcessOperation.ChappyObserverPreflight or
                FixedProcessOperation.ChappyInstallObserver or
                FixedProcessOperation.ChappyTrialObserver
                ? _observerRoot
                : _wvacRoot;
        return new FixedProcessLocation(
            fileName,
            workingDirectory,
            BuildEnvironment(operation));
    }

    public IReadOnlyList<FixedBindingPath> GetBindingPaths(FixedProcessOperation operation)
    {
        if (!_paths.TryGetValue(operation, out IReadOnlyList<FixedBindingPath>? result))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return result;
    }

    private IReadOnlyDictionary<FixedProcessOperation, IReadOnlyList<FixedBindingPath>>
        BuildPathCatalog()
    {
        Dictionary<FixedProcessOperation, IReadOnlyList<FixedBindingPath>> result = [];
        IReadOnlyList<FixedBindingPath> dotnetClosure = DotnetClosure();
        string programFiles = ExactFullPath(Environment.GetFolderPath(
            Environment.SpecialFolder.ProgramFiles));
        string devgen = Combine(
            _wvacRoot, "packages", "Microsoft.Windows.WDK.x64.10.0.26100.6584",
            "c", "tools", "10.0.26100.0", "x64", "devgen.exe");
        string inf2cat = Combine(
            _wvacRoot, "packages", "Microsoft.Windows.WDK.x64.10.0.26100.6584",
            "c", "bin", "10.0.26100.0", "x86", "Inf2Cat.exe");
        string signtool = Combine(
            _wvacRoot, "packages", "Microsoft.Windows.SDK.CPP.10.0.26100.6584",
            "c", "bin", "10.0.26100.0", "x64", "signtool.exe");
        string git = Combine(programFiles, "Git", "cmd", "git.exe");
        string gitRemoteHttps = Combine(
            programFiles, "Git", "mingw64", "libexec", "git-core",
            "git-remote-https.exe");
        string gh = Combine(programFiles, "GitHub CLI", "gh.exe");
        IReadOnlyList<FixedBindingPath> loaderSearchClosure = Unique([
            .. dotnetClosure.Where(static path =>
                path.LogicalId.StartsWith("loader/", StringComparison.Ordinal)),
            .. LoaderRootClosure("output/live-audio", _liveOutput, [], pinAdjacentDlls: false),
            .. LoaderRootClosure(
                "output/protected-receipts",
                _receiptsOutput,
                [],
                pinAdjacentDlls: false),
            .. LoaderRootClosure(
                "output/proof-operator",
                _operatorOutput,
                [],
                pinAdjacentDlls: false),
            .. LoaderRootClosure("app/node", Path.GetDirectoryName(_node)!, [_node], false),
            .. LoaderRootClosure(
                "app/windows-powershell",
                Path.GetDirectoryName(_powershell)!,
                [_powershell],
                false),
            .. LoaderRootClosure("app/csc", Path.GetDirectoryName(_csc)!, [_csc], false),
            .. LoaderRootClosure("app/devgen", Path.GetDirectoryName(devgen)!, [devgen], true),
            .. LoaderRootClosure("app/inf2cat", Path.GetDirectoryName(inf2cat)!, [inf2cat], true),
            .. LoaderRootClosure(
                "app/signtool",
                Path.GetDirectoryName(signtool)!,
                [signtool],
                true),
            .. LoaderRootClosure("app/git", Path.GetDirectoryName(git)!, [git], true),
            .. LoaderRootClosure(
                "app/git-remote-https",
                Path.GetDirectoryName(gitRemoteHttps)!,
                [gitRemoteHttps],
                true),
            .. LoaderRootClosure("app/gh", Path.GetDirectoryName(gh)!, [gh], true),
            .. LoaderRootClosure("cwd/wvac", _wvacRoot, [], pinAdjacentDlls: false),
            .. LoaderRootClosure("cwd/observer", _observerRoot, [], pinAdjacentDlls: false),
        ]);
        IReadOnlyList<FixedBindingPath> dotnetNonLoaderClosure = dotnetClosure
            .Where(static path =>
                !path.LogicalId.StartsWith("loader/", StringComparison.Ordinal))
            .ToArray();
        IReadOnlyList<FixedBindingPath> receiptClosure = OutputClosure(
            "output/protected-receipts",
            _receiptsOutput,
            ReceiptOutputNames);
        IReadOnlyList<FixedBindingPath> liveClosure = OutputClosure(
            "output/live-audio",
            _liveOutput,
            LiveOutputNames);
        IReadOnlyList<FixedBindingPath> operatorClosure = OutputClosure(
            "output/proof-operator",
            _operatorOutput,
            OperatorOutputNames);
        IReadOnlyList<FixedBindingPath> pnputilClosure = CreatePnpUtilExecutableClosure(
            _systemDirectory,
            _pnputil);
        IReadOnlyList<FixedBindingPath> bcdeditClosure =
            [PathFile("system/bcdedit.exe", _bcdedit)];
        string bitLockerModuleRoot = Combine(
            _systemRoot, "System32", "WindowsPowerShell", "v1.0", "Modules", "BitLocker");
        IReadOnlyList<FixedBindingPath> bitLockerClosure =
        [
            PathFile("system/bitlocker/BitLocker.Format.ps1xml", Combine(
                bitLockerModuleRoot, "BitLocker.Format.ps1xml")),
            PathFile("system/bitlocker/BitLocker.psd1", Combine(
                bitLockerModuleRoot, "BitLocker.psd1")),
            PathFile("system/bitlocker/BitLocker.psm1", Combine(
                bitLockerModuleRoot, "BitLocker.psm1")),
            PathFile("system/bitlocker/Microsoft.BitLocker.Structures.dll", Combine(
                bitLockerModuleRoot, "Microsoft.BitLocker.Structures.dll")),
            PathFile("system/bitlocker/ja-JP/BitLocker.psd1", Combine(
                bitLockerModuleRoot, "ja-JP", "BitLocker.psd1")),
        ];
        FixedBindingPath[] outputMemberships =
        [
            receiptClosure.Single(static path =>
                path.Kind == FixedBindingPathKind.OutputDirectoryMembership),
            liveClosure.Single(static path =>
                path.Kind == FixedBindingPathKind.OutputDirectoryMembership),
            operatorClosure.Single(static path =>
                path.Kind == FixedBindingPathKind.OutputDirectoryMembership),
        ];
        IReadOnlyList<FixedBindingPath> observerClosure = ObserverClosure();
        result.Add(FixedProcessOperation.CollectPins, Unique([
            PathFile("bootstrap/powershell", _powershell),
            PathFile("bootstrap/cmd", _cmd),
            PathFile("bootstrap/collector", Combine(_wvacRoot, "tools", "Get-WvacX64ProofPins.ps1")),
            PathFile("bootstrap/verifier", Combine(_wvacRoot, "tools", "Verify-WvacX64ProofPins.mjs")),
            PathFile("bootstrap/pin-reference", Combine(
                _wvacRoot, "src", "reference", "x64-proof-pins.mjs")),
            PathFile("bootstrap/node", _node),
            PathFile("bootstrap/git", git),
            PathFile("bootstrap/git-remote-https", gitRemoteHttps),
            PathFile("bootstrap/gh", gh),
            PathFile("bootstrap/bcdedit", Combine(Environment.SystemDirectory, "bcdedit.exe")),
            PathFile("bootstrap/pnputil", Combine(Environment.SystemDirectory, "pnputil.exe")),
            PathFile("bootstrap/package-inf", Combine(
                _wvacRoot, "driver", "out", "package", "Release", "Package",
                "VirtualAudioCable.inf")),
            PathFile("bootstrap/package-sys", Combine(
                _wvacRoot, "driver", "out", "package", "Release", "Package", "wvac.sys")),
            PathFile("bootstrap/package-cat", Combine(
                _wvacRoot, "driver", "out", "package", "Release", "Package", "wvac.cat")),
            PathFile("bootstrap/devgen", devgen),
            PathFile("bootstrap/inf2cat", inf2cat),
            PathFile("bootstrap/signtool", signtool),
            .. dotnetNonLoaderClosure,
            .. loaderSearchClosure,
            .. receiptClosure,
            .. liveClosure,
            .. operatorClosure,
            .. observerClosure,
            .. bitLockerClosure]));

        IReadOnlyList<FixedBindingPath> readinessClosure = Unique([
            PathFile("readiness/powershell", _powershell),
            PathFile("readiness/cmd", _cmd),
            PathFile("readiness/script", Combine(_wvacRoot, "tools", "Get-WvacV1Readiness.ps1")),
            PathFile("readiness/bcdedit", Combine(_systemDirectory, "bcdedit.exe")),
            PathFile("readiness/pnputil", Combine(_systemDirectory, "pnputil.exe")),
            PathFile("readiness/package-inf", Combine(
                _wvacRoot, "driver", "out", "package", "Release", "Package",
                "VirtualAudioCable.inf")),
            PathFile("readiness/package-sys", Combine(
                _wvacRoot, "driver", "out", "package", "Release", "Package", "wvac.sys")),
            PathFile("readiness/package-cat", Combine(
                _wvacRoot, "driver", "out", "package", "Release", "Package", "wvac.cat")),
            PathFile("readiness/devgen", devgen),
            PathFile("readiness/inf2cat", inf2cat),
            PathFile("readiness/signtool", signtool)]);
        readinessClosure = Unique([
            .. readinessClosure,
            PathFile("readiness/bitlocker-format", Combine(
                bitLockerModuleRoot, "BitLocker.Format.ps1xml")),
            PathFile("readiness/bitlocker-manifest", Combine(
                bitLockerModuleRoot, "BitLocker.psd1")),
            PathFile("readiness/bitlocker-module", Combine(
                bitLockerModuleRoot, "BitLocker.psm1")),
            PathFile("readiness/bitlocker-structures", Combine(
                bitLockerModuleRoot, "Microsoft.BitLocker.Structures.dll")),
            PathFile("readiness/bitlocker-localized-data", Combine(
                bitLockerModuleRoot, "ja-JP", "BitLocker.psd1")),
        ]);
        string[] readinessLogicalIds = readinessClosure.Select(static value => value.LogicalId)
            .OrderBy(static value => value, StringComparer.Ordinal).ToArray();
        if (!readinessLogicalIds.SequenceEqual(
                RequiredReadinessLogicalIds.OrderBy(static value => value, StringComparer.Ordinal),
                StringComparer.Ordinal))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        result.Add(FixedProcessOperation.CollectReadiness, Unique([
            .. readinessClosure, .. outputMemberships, .. loaderSearchClosure]));
        result.Add(FixedProcessOperation.CollectPrivateSecurityReadback, Unique([
            .. readinessClosure, .. outputMemberships, .. loaderSearchClosure]));
        result.Add(FixedProcessOperation.DeleteDriverPackage, Unique([
            .. pnputilClosure, .. outputMemberships]));
        result.Add(FixedProcessOperation.AddDriverPackage, Unique([
            .. pnputilClosure, .. outputMemberships]));
        result.Add(FixedProcessOperation.AddRootDevice, Unique([
            PathFile("install/devgen", devgen),
            .. LoaderRootClosure("install/devgen", Path.GetDirectoryName(devgen)!,
                [devgen], true),
            .. outputMemberships]));
        IReadOnlyList<FixedBindingPath> inf2catClosure = Unique([
            PathFile("signing/inf2cat", inf2cat),
            .. LoaderRootClosure("signing/inf2cat", Path.GetDirectoryName(inf2cat)!,
                [inf2cat], true),
            .. outputMemberships]);
        IReadOnlyList<FixedBindingPath> signtoolClosure = Unique([
            PathFile("signing/signtool", signtool),
            .. LoaderRootClosure("signing/signtool", Path.GetDirectoryName(signtool)!,
                [signtool], true),
            .. outputMemberships]);
        result.Add(FixedProcessOperation.RegenerateRunCopyCatalog, inf2catClosure);
        foreach (FixedProcessOperation operation in new[]
        {
            FixedProcessOperation.SignRunCopySys,
            FixedProcessOperation.SignRunCopyCatalog,
            FixedProcessOperation.VerifyRunCopySysSignature,
            FixedProcessOperation.VerifyRunCopyCatalogSignature,
            FixedProcessOperation.VerifyRunCopySysCatalogMembership,
            FixedProcessOperation.VerifyRunCopyInfCatalogMembership,
        })
        {
            result.Add(operation, signtoolClosure);
        }
        result.Add(FixedProcessOperation.RestoreTestSigningAbsent, Unique([
            .. bcdeditClosure, .. outputMemberships]));
        result.Add(FixedProcessOperation.RestoreTestSigningExplicitOff, Unique([
            .. bcdeditClosure, .. outputMemberships]));
        result.Add(FixedProcessOperation.EnableTestSigning, Unique([
            .. bcdeditClosure, .. outputMemberships]));
        result.Add(FixedProcessOperation.ResumeBitLockerSystemVolume, Unique([
            PathFile("system/powershell.exe", _powershell),
            .. bitLockerClosure,
            .. outputMemberships]));
        result.Add(FixedProcessOperation.SuspendBitLockerSystemVolume, Unique([
            PathFile("system/powershell.exe", _powershell),
            .. bitLockerClosure,
            .. outputMemberships]));
        result.Add(FixedProcessOperation.ProtectedReceiptsRootAbsent, Unique([
            .. receiptClosure.Where(static path =>
                path.Kind != FixedBindingPathKind.OutputDirectoryMembership),
            .. outputMemberships,
            .. loaderSearchClosure,
            .. dotnetNonLoaderClosure]));
        result.Add(FixedProcessOperation.ProtectedReceiptsSelftest, Unique([
            .. receiptClosure.Where(static path =>
                path.Kind != FixedBindingPathKind.OutputDirectoryMembership),
            .. outputMemberships,
            .. loaderSearchClosure,
            .. dotnetNonLoaderClosure]));
        result.Add(FixedProcessOperation.LiveAudioSnapshotDigest, Unique([
            .. liveClosure.Where(static path =>
                path.Kind != FixedBindingPathKind.OutputDirectoryMembership),
            .. outputMemberships,
            .. loaderSearchClosure,
            .. dotnetNonLoaderClosure]));
        result.Add(FixedProcessOperation.LiveAudioAttestedProbe, Unique([
            .. liveClosure.Where(static path =>
                path.Kind != FixedBindingPathKind.OutputDirectoryMembership),
            .. outputMemberships,
            .. loaderSearchClosure,
            .. dotnetNonLoaderClosure]));
        result.Add(FixedProcessOperation.LiveAudioTrialVerify, Unique([
            .. liveClosure.Where(static path =>
                path.Kind != FixedBindingPathKind.OutputDirectoryMembership),
            .. outputMemberships,
            .. loaderSearchClosure,
            .. dotnetNonLoaderClosure]));
        result.Add(FixedProcessOperation.LiveAudioFirstSound, Unique([
            .. liveClosure.Where(static path =>
                path.Kind != FixedBindingPathKind.OutputDirectoryMembership),
            .. outputMemberships,
            .. loaderSearchClosure,
            .. dotnetNonLoaderClosure]));
        result.Add(FixedProcessOperation.LiveAudioProbe, Unique([
            .. liveClosure.Where(static path =>
                path.Kind != FixedBindingPathKind.OutputDirectoryMembership),
            .. outputMemberships,
            .. loaderSearchClosure,
            .. dotnetNonLoaderClosure]));
        result.Add(FixedProcessOperation.LiveAudioTargetAbsentAttestorSmoke, Unique([
            .. liveClosure.Where(static path =>
                path.Kind != FixedBindingPathKind.OutputDirectoryMembership),
            .. outputMemberships,
            .. loaderSearchClosure,
            .. dotnetNonLoaderClosure]));
        result.Add(FixedProcessOperation.LiveAudioOrdinaryAudioSmoke, Unique([
            .. liveClosure.Where(static path =>
                path.Kind != FixedBindingPathKind.OutputDirectoryMembership),
            .. outputMemberships,
            .. loaderSearchClosure,
            .. dotnetNonLoaderClosure]));
        result.Add(FixedProcessOperation.LiveAudioSelftest, Unique([
            .. liveClosure.Where(static path =>
                path.Kind != FixedBindingPathKind.OutputDirectoryMembership),
            .. outputMemberships,
            .. loaderSearchClosure,
            .. dotnetNonLoaderClosure]));
        result.Add(FixedProcessOperation.ChappyObserverPreflight, Unique([
            .. observerClosure, .. outputMemberships, .. loaderSearchClosure]));
        result.Add(FixedProcessOperation.ChappyInstallObserver, Unique([
            .. observerClosure, .. outputMemberships, .. loaderSearchClosure]));
        result.Add(FixedProcessOperation.ChappyTrialObserver, Unique([
            .. observerClosure, .. outputMemberships, .. loaderSearchClosure]));
        if (SessionOperationValues.Any(operation =>
                !result.TryGetValue(operation, out IReadOnlyList<FixedBindingPath>? paths) ||
                outputMemberships.Any(expected => !paths.Any(actual =>
                    string.Equals(actual.LogicalId, expected.LogicalId, StringComparison.Ordinal) &&
                    string.Equals(actual.Path, expected.Path, StringComparison.Ordinal) &&
                    actual.Kind == expected.Kind &&
                    string.Equals(
                        actual.ExpectedMembershipSha256,
                        expected.ExpectedMembershipSha256,
                        StringComparison.Ordinal)))))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        return new ReadOnlyDictionary<FixedProcessOperation, IReadOnlyList<FixedBindingPath>>(result);
    }

    internal static IReadOnlyList<FixedBindingPath> CreateProofOperatorManagedClosure(
        string executablePath)
    {
        string exactExecutable = ExactFullPath(executablePath);
        if (!string.Equals(
                Path.GetFileName(exactExecutable),
                "Wvac.ProofOperator.exe",
                StringComparison.Ordinal))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        string outputRoot = ExactFullPath(Path.GetDirectoryName(exactExecutable) ??
            throw new OperatorException(OperatorReason.ProcessRejected));
        RequireExactDirectoryEntries(outputRoot, OperatorOutputNames);
        string programFiles = ExactFullPath(Environment.GetFolderPath(
            Environment.SpecialFolder.ProgramFiles));
        string dotnetRoot = Combine(programFiles, "dotnet");
        return Unique([
            .. OutputClosure(
                "native-smoke/output",
                outputRoot,
                OperatorOutputNames),
            .. LoaderRootClosure(
                "native-smoke/output",
                outputRoot,
                [],
                pinAdjacentDlls: false),
            .. DotnetClosure(dotnetRoot)]);
    }

    // Stateless closure only: constructing the historical catalog would also bind its
    // observer, receipt and old package graph. No historical approval/pin parser is used here.
    internal static IReadOnlyList<FixedBindingPath> CreateWitnessedFirstSoundClosure(
        string wvacRoot, string dotnetRoot)
    {
        string output = Combine(wvacRoot, "tests", "live", "Wvac.LiveAudio", "bin", "Release",
            TargetFramework, "win-x64");
        RequireExactDirectoryEntries(output, LiveOutputNames);
        List<FixedBindingPath> paths = [
            .. OutputClosure("witnessed/output", output, LiveOutputNames),
            new("witnessed/output/exact-membership", output, FixedBindingPathKind.ExactDirectoryMembership,
                WindowsFixedFileIdentityReader.ComputeExactDirectoryMembershipSha256(
                    LiveOutputNames.Select(name => (name, false)))),
            .. LoaderRootClosure("witnessed/cwd", wvacRoot, [], true),
        ];
        // Bind every installed host/runtime namespace instead of assuming that separately
        // selecting the largest 10.0.* directories proves the apphost's actual resolution.
        foreach (string relative in new[] { "host/fxr", "shared/Microsoft.NETCore.App" })
        {
            string parent = Combine(dotnetRoot, relative.Replace('/', Path.DirectorySeparatorChar));
            string prefix = "witnessed/dotnet/" + relative;
            paths.Add(PathExactDirectoryMembership(prefix + "/membership", parent));
            var versions = new DirectoryInfo(parent).GetDirectories();
            if (versions.Length is < 1 or > 32) throw new OperatorException(OperatorReason.ProcessRejected);
            foreach (var version in versions.OrderBy(v => v.Name, StringComparer.Ordinal))
            {
                if (!Version.TryParse(version.Name, out _) ||
                    (version.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new OperatorException(OperatorReason.ProcessRejected);
                var pending = new Stack<DirectoryInfo>();
                pending.Push(version);
                int count = 0;
                int files = 0;
                while (pending.TryPop(out var directory))
                {
                    if (++count > 512 || (directory.Attributes & FileAttributes.ReparsePoint) != 0)
                        throw new OperatorException(OperatorReason.ProcessRejected);
                    string suffix = Path.GetRelativePath(parent, directory.FullName).Replace('\\', '/');
                    paths.Add(new(prefix + "/" + suffix + "/membership", directory.FullName,
                        FixedBindingPathKind.ExactDirectoryMembership,
                        WindowsFixedFileIdentityReader.ReadWitnessedNamespaceSha256(directory.FullName)));
                    foreach (var file in directory.GetFiles())
                    {
                        if (++files > 1024 || (file.Attributes & FileAttributes.ReparsePoint) != 0)
                            throw new OperatorException(OperatorReason.ProcessRejected);
                        string fileSuffix = Path.GetRelativePath(parent, file.FullName).Replace('\\', '/');
                        paths.Add(PathFile(prefix + "/" + fileSuffix, file.FullName));
                    }
                    foreach (var child in directory.GetDirectories()) pending.Push(child);
                }
            }
        }
        return Unique([.. paths]);
    }

    private IReadOnlyList<FixedBindingPath> DotnetClosure() => DotnetClosure(_dotnetRoot);

    private static IReadOnlyList<FixedBindingPath> DotnetClosure(string dotnetRoot)
    {
        string runtimeParent = Combine(dotnetRoot, "shared", "Microsoft.NETCore.App");
        string hostFxrParent = Combine(dotnetRoot, "host", "fxr");
        (string runtime, string runtimeMembershipSha256) = SelectBoundVersionDirectory(
            runtimeParent,
            "10.0.");
        (string hostFxr, string hostFxrMembershipSha256) = SelectBoundVersionDirectory(
            hostFxrParent,
            "10.0.");
        return Unique([
            PathFile("dotnet/executable", Combine(dotnetRoot, "dotnet.exe")),
            PathDirectoryMembership(
                "dotnet/runtime-parent-membership",
                runtimeParent,
                runtimeMembershipSha256),
            PathDirectoryMembership(
                "dotnet/hostfxr-parent-membership",
                hostFxrParent,
                hostFxrMembershipSha256),
            PathExactDirectoryMembership(
                "loader/dotnet/runtime-parent/membership",
                runtimeParent),
            PathExactDirectoryMembership(
                "loader/dotnet/hostfxr-parent/membership",
                hostFxrParent),
            PathExactDirectoryMembership(
                "loader/dotnet/runtime/membership",
                runtime),
            PathExactDirectoryMembership(
                "loader/dotnet/hostfxr/membership",
                hostFxr),
            .. TreeClosure("dotnet/runtime", runtime, ["."], []),
            .. TreeClosure("dotnet/hostfxr", hostFxr, ["."], [])]);
    }

    private IReadOnlyList<FixedBindingPath> ObserverClosure() => Unique(
        PathFile("observer/node", _node),
        PathFile("observer/powershell", _powershell),
        PathFile("observer/csc", _csc),
        PathFile("observer/cmd", _cmd),
        PathFile("observer/scripts/core/audio-routing-plan.mjs", Combine(
            _observerRoot, "scripts", "core", "audio-routing-plan.mjs")),
        PathFile("observer/scripts/core/default-endpoint-observer-containment.mjs", Combine(
            _observerRoot, "scripts", "core", "default-endpoint-observer-containment.mjs")),
        PathFile("observer/scripts/core/default-endpoint-observer.mjs", Combine(
            _observerRoot, "scripts", "core", "default-endpoint-observer.mjs")),
        PathFile("observer/scripts/core/diagnostic-redaction.mjs", Combine(
            _observerRoot, "scripts", "core", "diagnostic-redaction.mjs")),
        PathFile("observer/scripts/windows/audio-poc.mjs", Combine(
            _observerRoot, "scripts", "windows", "audio-poc.mjs")),
        PathFile("observer/scripts/windows/CoreAudioEndpointObserver.cs", Combine(
            _observerRoot, "scripts", "windows", "CoreAudioEndpointObserver.cs")),
        PathFile("observer/scripts/windows/default-endpoint-observer.mjs", Combine(
            _observerRoot, "scripts", "windows", "default-endpoint-observer.mjs")),
        PathFile("observer/scripts/windows/JobContainedProcessHost.cs", Combine(
            _observerRoot, "scripts", "windows", "JobContainedProcessHost.cs")),
        PathFile("observer/scripts/windows/job-contained-default-endpoint-observer.mjs", Combine(
            _observerRoot, "scripts", "windows", "job-contained-default-endpoint-observer.mjs")),
        PathFile("observer/scripts/windows/Start-JobContainedDefaultEndpointObserver.ps1", Combine(
            _observerRoot, "scripts", "windows", "Start-JobContainedDefaultEndpointObserver.ps1")),
        PathFile("observer/scripts/windows/Watch-DefaultAudioEndpoints.ps1", Combine(
            _observerRoot, "scripts", "windows", "Watch-DefaultAudioEndpoints.ps1")));

    private static IReadOnlyList<FixedBindingPath> OutputClosure(
        string prefix,
        string root,
        string[] names) =>
        [
            PathOutputDirectoryMembership(
                $"{prefix}/membership",
                root,
                WindowsFixedFileIdentityReader.ComputeOutputDirectoryMembershipSha256(names)),
            .. names.Where(static name => !name.EndsWith(".pdb", StringComparison.Ordinal))
                .Select(name => PathFile($"{prefix}/{name}", Combine(root, name))),
        ];

    private static IReadOnlyList<FixedBindingPath> LoaderRootClosure(
        string rootId,
        string root,
        IReadOnlyList<string> explicitFiles,
        bool pinAdjacentDlls)
    {
        string exactRoot = ExactFullPath(root);
        _ = WindowsFixedFileIdentityReader.ReadExactDirectoryMembership(exactRoot);
        Dictionary<string, string> pinned = new(StringComparer.OrdinalIgnoreCase);
        foreach (string file in explicitFiles)
        {
            string exactFile = ExactFullPath(file);
            if (!string.Equals(
                    ExactFullPath(Path.GetDirectoryName(exactFile) ?? string.Empty),
                    exactRoot,
                    StringComparison.Ordinal) ||
                !pinned.TryAdd(Path.GetFileName(exactFile), exactFile))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
        }
        if (pinAdjacentDlls)
        {
            try
            {
                foreach (FileInfo file in new DirectoryInfo(exactRoot).GetFiles()
                             .Where(static file => string.Equals(
                                 file.Extension,
                                 ".dll",
                                 StringComparison.OrdinalIgnoreCase)))
                {
                    if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        throw new OperatorException(OperatorReason.ProcessRejected);
                    }
                    pinned.TryAdd(file.Name, ExactFullPath(file.FullName));
                }
            }
            catch (OperatorException)
            {
                throw;
            }
            catch
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
        }

        FixedBindingPath[] files = pinned.OrderBy(static pair => pair.Key, StringComparer.Ordinal)
            .Select((pair, index) => PathFile(
                $"loader/{rootId}/file/{index:D4}",
                pair.Value))
            .ToArray();
        return
        [
            PathExactDirectoryMembership($"loader/{rootId}/membership", exactRoot),
            .. files,
        ];
    }

    internal static IReadOnlyList<FixedBindingPath> CreatePnpUtilExecutableClosure(
        string systemDirectory,
        string executable)
    {
        string exactRoot = ExactFullPath(systemDirectory);
        string exactExecutable = ExactFullPath(executable);
        if (!string.Equals(
                ExactFullPath(Path.GetDirectoryName(exactExecutable) ?? string.Empty),
                exactRoot,
                StringComparison.OrdinalIgnoreCase))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return [PathFile("system/pnputil.exe", exactExecutable)];
    }

    private static IReadOnlyList<FixedBindingPath> TreeClosure(
        string logicalPrefix,
        string root,
        IReadOnlyList<string> relativeDirectories,
        IReadOnlyList<string> relativeFiles)
    {
        List<FixedBindingPath> result = [];
        foreach (string relative in relativeFiles)
        {
            result.Add(PathFile(
                $"{logicalPrefix}/{relative.Replace('\\', '/')}",
                Combine(root, relative)));
        }

        foreach (string relativeDirectory in relativeDirectories)
        {
            string directory = relativeDirectory == "." ? root : Combine(root, relativeDirectory);
            IReadOnlyList<FileInfo> files = EnumerateFixedTreeFiles(directory);
            if (files.Count == 0 || files.Count > 512)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }

            foreach (FileInfo file in files.OrderBy(
                         static value => value.FullName,
                         StringComparer.Ordinal))
            {
                string relativePath = Path.GetRelativePath(root, file.FullName).Replace('\\', '/');
                result.Add(PathFile($"{logicalPrefix}/{relativePath}", file.FullName));
            }
        }

        return Unique([.. result]);
    }

    private static IReadOnlyList<FileInfo> EnumerateFixedTreeFiles(string root)
    {
        HashSet<string> excludedDirectories = new(
            [".git", "bin", "node_modules", "obj"],
            StringComparer.Ordinal);
        Stack<DirectoryInfo> pending = new();
        List<FileInfo> files = [];
        pending.Push(new DirectoryInfo(root));
        try
        {
            while (pending.Count > 0)
            {
                DirectoryInfo directory = pending.Pop();
                if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    throw new OperatorException(OperatorReason.ProcessRejected);
                }
                foreach (FileSystemInfo entry in directory.GetFileSystemInfos())
                {
                    if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        throw new OperatorException(OperatorReason.ProcessRejected);
                    }
                    if (entry is DirectoryInfo child)
                    {
                        if (!excludedDirectories.Contains(child.Name))
                        {
                            pending.Push(child);
                        }
                    }
                    else if (entry is FileInfo file)
                    {
                        files.Add(file);
                        if (files.Count > 512)
                        {
                            throw new OperatorException(OperatorReason.ProcessRejected);
                        }
                    }
                }
            }
            return files;
        }
        catch (OperatorException)
        {
            throw;
        }
        catch
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
    }

    private static IReadOnlyList<FixedBindingPath> Unique(params FixedBindingPath[] values)
    {
        Dictionary<string, FixedBindingPath> unique = new(StringComparer.Ordinal);
        foreach (FixedBindingPath value in values)
        {
            if (!unique.TryAdd(value.LogicalId, value) ||
                !string.Equals(value.Path, ExactFullPath(value.Path), StringComparison.Ordinal))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
        }

        return unique.Values.OrderBy(static value => value.LogicalId, StringComparer.Ordinal).ToArray();
    }

    private static FixedBindingPath PathFile(string logicalId, string path) =>
        new(logicalId, ExactFullPath(path), FixedBindingPathKind.File);

    private static FixedBindingPath PathDirectoryMembership(
        string logicalId,
        string path,
        string expectedMembershipSha256) => new(
            logicalId,
            ExactFullPath(path),
            FixedBindingPathKind.DirectoryMembership,
            expectedMembershipSha256);

    private static FixedBindingPath PathOutputDirectoryMembership(
        string logicalId,
        string path,
        string expectedMembershipSha256) => new(
            logicalId,
            ExactFullPath(path),
            FixedBindingPathKind.OutputDirectoryMembership,
            expectedMembershipSha256);

    private static FixedBindingPath PathExactDirectoryMembership(
        string logicalId,
        string path)
    {
        string exact = ExactFullPath(path);
        string expected = WindowsFixedFileIdentityReader.ReadExactDirectoryMembership(exact).Sha256;
        return new FixedBindingPath(
            logicalId,
            exact,
            FixedBindingPathKind.ExactDirectoryMembership,
            expected);
    }

    private IReadOnlyDictionary<string, string> BuildEnvironment(FixedProcessOperation operation)
    {
        Dictionary<string, string> result = new(StringComparer.Ordinal);
        foreach (string name in FixedProcessCatalog.AllowedEnvironmentNames(operation))
        {
            string? value = name switch
            {
                "APPDATA" => _appData,
                "ComSpec" => _cmd,
                "DOTNET_ROOT_X64" => _dotnetRoot,
                "LOCALAPPDATA" => _localAppData,
                "OS" => "Windows_NT",
                "ProgramData" => _programData,
                "SystemDrive" => Path.GetPathRoot(_systemRoot)?.TrimEnd('\\'),
                "SystemRoot" => _systemRoot,
                "TEMP" or "TMP" => _temp,
                "USERPROFILE" => _userProfile,
                "WINDIR" => _systemRoot,
                _ => throw new OperatorException(OperatorReason.ProcessRejected),
            };
            if (!string.IsNullOrEmpty(value) &&
                !FixedProcessCatalog.IsForbiddenEnvironmentName(name))
            {
                result.Add(name, value);
            }
        }

        return new ReadOnlyDictionary<string, string>(result);
    }

    private static FixedExecutable ExpectedExecutable(FixedProcessOperation operation) => operation switch
    {
        FixedProcessOperation.CollectPins or FixedProcessOperation.CollectReadiness or
        FixedProcessOperation.CollectPrivateSecurityReadback =>
            FixedExecutable.WindowsPowerShell,
        FixedProcessOperation.AddRootDevice => FixedExecutable.DevGen,
        FixedProcessOperation.AddDriverPackage or
        FixedProcessOperation.DeleteDriverPackage => FixedExecutable.PnpUtil,
        FixedProcessOperation.RegenerateRunCopyCatalog => FixedExecutable.Inf2Cat,
        FixedProcessOperation.SignRunCopySys or
        FixedProcessOperation.SignRunCopyCatalog or
        FixedProcessOperation.VerifyRunCopySysSignature or
        FixedProcessOperation.VerifyRunCopyCatalogSignature or
        FixedProcessOperation.VerifyRunCopySysCatalogMembership or
        FixedProcessOperation.VerifyRunCopyInfCatalogMembership => FixedExecutable.SignTool,
        FixedProcessOperation.EnableTestSigning or
        FixedProcessOperation.RestoreTestSigningAbsent or
        FixedProcessOperation.RestoreTestSigningExplicitOff => FixedExecutable.BcdEdit,
        FixedProcessOperation.SuspendBitLockerSystemVolume or
        FixedProcessOperation.ResumeBitLockerSystemVolume =>
            FixedExecutable.WindowsPowerShell,
        FixedProcessOperation.ChappyObserverPreflight or
        FixedProcessOperation.ChappyInstallObserver or
        FixedProcessOperation.ChappyTrialObserver => FixedExecutable.Node,
        FixedProcessOperation.ProtectedReceiptsRootAbsent or
        FixedProcessOperation.ProtectedReceiptsSelftest => FixedExecutable.ProtectedReceipts,
        FixedProcessOperation.LiveAudioSnapshotDigest or
        FixedProcessOperation.LiveAudioAttestedProbe or
        FixedProcessOperation.LiveAudioTrialVerify or
        FixedProcessOperation.LiveAudioFirstSound or
        FixedProcessOperation.LiveAudioProbe or
        FixedProcessOperation.LiveAudioTargetAbsentAttestorSmoke or
        FixedProcessOperation.LiveAudioOrdinaryAudioSmoke or
        FixedProcessOperation.LiveAudioSelftest => FixedExecutable.LiveAudio,
        _ => throw new OperatorException(OperatorReason.ProcessRejected),
    };

    private static (string Path, string MembershipSha256) SelectBoundVersionDirectory(
        string root,
        string requiredPrefix)
    {
        try
        {
            (IReadOnlyList<string> firstNames, string firstSha256) =
                WindowsFixedFileIdentityReader.ReadVersionDirectoryMembership(root);
            string[] candidates = firstNames
                .Where(name => name.StartsWith(requiredPrefix, StringComparison.Ordinal) &&
                    Version.TryParse(name, out _))
                .OrderByDescending(static name => Version.Parse(name))
                .ToArray();
            (IReadOnlyList<string> secondNames, string secondSha256) =
                WindowsFixedFileIdentityReader.ReadVersionDirectoryMembership(root);
            if (candidates.Length == 0 ||
                !string.Equals(firstSha256, secondSha256, StringComparison.Ordinal) ||
                !firstNames.SequenceEqual(secondNames, StringComparer.Ordinal))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }

            return (Combine(root, candidates[0]), firstSha256);
        }
        catch (OperatorException)
        {
            throw;
        }
        catch
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
    }

    private static void RequireExactDirectoryEntries(string path, string[] names)
    {
        try
        {
            DirectoryInfo directory = new(path);
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            string[] actual = directory.GetFileSystemInfos().Select(static value => value.Name)
                .OrderBy(static value => value, StringComparer.Ordinal).ToArray();
            string[] expected = names.OrderBy(static value => value, StringComparer.Ordinal).ToArray();
            if (!actual.SequenceEqual(expected, StringComparer.Ordinal))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
        }
        catch (OperatorException)
        {
            throw;
        }
        catch
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
    }

    private static string Combine(string first, params string[] rest)
    {
        string value = first;
        foreach (string segment in rest)
        {
            value = Path.Combine(value, segment);
        }
        return ExactFullPath(value);
    }

    private static string ExactFullPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.IndexOf('\0') >= 0)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        return Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar);
    }

    private static string TrimDirectory(string path) =>
        Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar);
}

internal static class ProductionProcessBindings
{
    internal static (
        PinBoundProcessBindingController Controller,
        FixedProcessRunner Runner) CreateBootstrap()
    {
        ProductionFixedProcessBindingCatalog catalog =
            ProductionFixedProcessBindingCatalog.CreateFromRunningAssembly();
        PinBoundProcessBindingController controller = new(
            catalog,
            new WindowsFixedFileIdentityReader());
        FixedProcessRunner runner = new(
            controller,
            controller,
            new WindowsFixedChildProcessFactory(),
            new WindowsKillOnCloseJobFactory(),
            new SystemProcessRunnerClock());
        return (controller, runner);
    }
}
