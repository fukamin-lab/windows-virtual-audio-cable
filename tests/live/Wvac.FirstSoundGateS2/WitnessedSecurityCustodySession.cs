using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// Independent input owner. It has no runner, executable resolver, token or observation/origin issuer.
internal sealed class WitnessedSecurityCustodySession : IDisposable
{
    private readonly object _gate = new();
    private readonly List<IFixedFileIdentityLease> _leases = [];
    private readonly List<CancellationTokenRegistration> _registrations = [];
    private readonly HashSet<string> _ids = new(StringComparer.Ordinal);
    private readonly HashSet<string> _paths = new(StringComparer.OrdinalIgnoreCase);
    private bool _opening = true, _released;
    private volatile bool _revoked;
    private int _validating, _publishing;
    private readonly HashSet<ReadBorrow> _borrows = [];
    private readonly System.Runtime.CompilerServices.ConditionalWeakTable<HeldSecurityInputs, WitnessedSecurityCustodySession> _published = new();
    private string _binding = "";
    private IFixedFileContentLease? _helper;
    private readonly Dictionary<string, IFixedFileIdentityLease> _heldFiles = new(StringComparer.OrdinalIgnoreCase);
    private WitnessedSecurityManifestGraph? _graph;
    private WitnessedSecurityLoaderInputs? _loader;
    private WitnessedSecurityPublisherPolicyInputs? _publisher;
    private string _sourceSha256 = "", _builderSha256 = "";
    private string _root = "", _windows = "";
    private readonly TaskCompletionSource _breakSignal = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _breakCancellation = new();
    private bool _observationConsumed;
    internal bool IsSoftware { get; private set; }
    internal Task BreakRequested => _breakSignal.Task;
    internal CancellationToken BreakCancellationToken => _breakCancellation.Token;
    private WitnessedSecurityCustodySession() { }
    internal static WitnessedSecurityCustodySession PrepareCurrent(string root)
    {
        root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess ||
            Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory) != WitnessedModuleAssociation.Output(root))
            throw Closed();
        return Open(root, Environment.GetFolderPath(Environment.SpecialFolder.Windows), WitnessedCandidateIdentityReader.ForSecurityInputs());
    }
    internal static WitnessedSecurityCustodySession ForSoftwareVerification(string root, RecoveryCardStore store,
        IFixedFileIdentityReader reader)
    {
        WitnessedProcessCatalog.RequireSoftwareRoot(root, store);
        var owner = Open(root, Path.Combine(root, "software-windows"), reader);
        owner.IsSoftware = true;
        return owner;
    }
    private static WitnessedSecurityCustodySession Open(string root, string windows, IFixedFileIdentityReader reader)
    {
        var owner = new WitnessedSecurityCustodySession { _root = root, _windows = windows };
        try
        {
            var acquisition = WitnessedSecurityCatalog.Acquire(root, windows, path => owner.Hold(path, reader),
                path => owner.HeldFile(path), owner.RequireHeld);
            owner._graph = acquisition.Graph;
            owner._publisher = acquisition.PublisherPolicy;
            owner._loader = WitnessedSecurityLoaderInputs.Acquire(windows, owner.HeldFile, owner.RequireHeld);
            owner.RequireHeld();
            owner._sourceSha256 = owner.HeldFile(Path.Combine(root, "tools/security-readback/SecurityReadbackNative.cs")).Identity.Sha256;
            owner._builderSha256 = owner.HeldFile(Path.Combine(root, "tools/Build-WvacSecurityReadbackNative.ps1")).Identity.Sha256;
            owner._binding = WitnessedRecoveryCodec.Digest(new { domain = "WVAC_SECURITY_INPUT_CUSTODY_V4",
                manifestGraphSha256 = owner._graph.Sha256,
                loaderInputsSha256 = owner._loader.Sha256,
                publisherPolicyInputsSha256 = owner._publisher.Sha256,
                inputs = owner._leases.Select(x => new { x.Identity.LogicalId, kind = (int)x.Identity.Kind,
                    x.Identity.VolumeSerialNumber, x.Identity.FileIndex, x.Identity.Length,
                    x.Identity.LastWriteFileTime, x.Identity.Attributes, x.Identity.Sha256 }).ToArray() });
            owner.RequireHeld();
            owner._opening = false;
            owner.RequireHeld();
            return owner;
        }
        catch { owner._opening = false; owner.Dispose(); throw; }
    }
    private void Hold(FixedBindingPath path, IFixedFileIdentityReader reader)
    {
        lock (_gate)
        {
            CheckOpen();
            if (!_ids.Add(path.LogicalId) || !_paths.Add(Path.GetFullPath(path.Path))) throw Closed();
            var lease = reader.OpenVerified(path);
            _leases.Add(lease); // Ownership precedes registration, including already-cancelled callbacks.
            if (path.Kind == FixedBindingPathKind.File) _heldFiles.Add(Path.GetFullPath(path.Path), lease);
            _registrations.Add(lease.BreakCancellationToken.UnsafeRegister(
                static state => ((WitnessedSecurityCustodySession)state!).ObserveBreak(), this));
            var identity = lease.Identity;
            if (identity.LogicalId != path.LogicalId || identity.Kind != path.Kind ||
                !ContractPatterns.IsSha256(identity.Sha256) ||
                (identity.Attributes & (uint)FileAttributes.ReparsePoint) != 0 ||
                ((identity.Attributes & (uint)FileAttributes.Directory) != 0) != (path.Kind != FixedBindingPathKind.File) ||
                (path.ExpectedMembershipSha256 is string expected && identity.Sha256 != expected)) throw Closed();
            if (path.Path.EndsWith(Path.Combine("security-readback-native", "Release", "Wvac.SecurityReadback.Native.dll"), StringComparison.Ordinal))
                _helper = lease as IFixedFileContentLease ?? throw Closed();
            RequireHeld();
        }
    }
    private IFixedFileContentLease HeldFile(string path)
    {
        if (!_heldFiles.TryGetValue(Path.GetFullPath(path), out var lease) || lease is not IFixedFileContentLease content) throw Closed();
        return content;
    }
    // The native namespace notification stack may not wait for/dispose its own wait callback.
    private void ObserveBreak()
    {
        _revoked = true;
        _breakSignal.TrySetResult();
        // Never wait for process containment from a native namespace notification callback.
        _ = _breakCancellation.CancelAsync();
    }
    private void CheckOpen() { if (_revoked || _released) throw Closed(); }
    private void RequireHeld()
    {
        lock (_gate)
        {
            CheckOpen();
            _validating++;
            try
            {
                foreach (var lease in _leases)
                    if (lease.IsBreakRequested || !lease.ConfirmCurrent()) throw Closed();
                // A later callback may revoke this owner or an earlier-confirmed lease.
                CheckOpen();
                if (_leases.Any(x => x.IsBreakRequested)) throw Closed();
            }
            catch { ObserveBreak(); throw; }
            finally { _validating--; ReleaseIfUnborrowed(); }
        }
    }
    internal ReadBorrow BorrowForRead()
    {
        lock (_gate)
        {
            if (_observationConsumed) throw Closed();
            RequireHeld();
            var borrow = new ReadBorrow(this); _borrows.Add(borrow); return borrow;
        }
    }
    internal ReadBorrow BeginObservationAttempt()
    {
        lock (_gate)
        {
            if (_observationConsumed || _borrows.Count != 0) throw Closed();
            _observationConsumed = true;
            RequireHeld();
            var borrow = new ReadBorrow(this); _borrows.Add(borrow); return borrow;
        }
    }
    internal void QuarantineObservation() => ObserveBreak();
    internal bool IsCurrentReadback(HeldSecurityInputs value)
    {
        lock (_gate) { RequireHeld(); return value.BelongsTo(this) && _published.TryGetValue(value, out var issuer) && ReferenceEquals(issuer, this); }
    }
    internal FixedProcessLocation GetterLocation()
    {
        RequireHeld();
        return new(Path.Combine(_windows, "System32/WindowsPowerShell/v1.0/powershell.exe"), _root,
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["SystemRoot"] = _windows, ["WINDIR"] = _windows });
    }
    private HeldSecurityInputs Publish(ReadBorrow borrow)
    {
        lock (_gate)
        {
            RequireBorrow(borrow);
            _publishing++;
            byte[]? bytes = null;
            try
            {
                RequireHeld(); RequireBorrow(borrow);
                bytes = (_helper ?? throw Closed()).ReadVerifiedFileBytes(1024 * 1024);
                if (bytes.Length > 1024 * 1024 || bytes.Length != _helper.Identity.Length ||
                    RecoveryCard.Sha256Hex(bytes) != _helper.Identity.Sha256) throw Closed();
                using var pe = new PEReader(new MemoryStream(bytes, writable: false));
                if (!pe.HasMetadata) throw Closed();
                var metadata = pe.GetMetadataReader();
                if (!metadata.IsAssembly || metadata.GetString(metadata.GetAssemblyDefinition().Name) != "Wvac.SecurityReadback.Native" ||
                    metadata.GetGuid(metadata.GetModuleDefinition().Mvid) == Guid.Empty || metadata.AssemblyFiles.Any()) throw Closed();
                RequireHeld(); RequireBorrow(borrow);
                var result = new HeldSecurityInputs(this, _binding, _leases.Count(x => x.Identity.Kind == FixedBindingPathKind.File),
                    _leases.Count(x => x.Identity.Kind == FixedBindingPathKind.ExactDirectoryMembership),
                    _graph ?? throw Closed(), _sourceSha256, _builderSha256, _loader ?? throw Closed(), _publisher ?? throw Closed());
                _published.Add(result, this); return result;
            }
            catch { _revoked = true; throw; }
            finally
            {
                if (bytes is not null) CryptographicOperations.ZeroMemory(bytes);
                _publishing--; ReleaseIfUnborrowed();
            }
        }
    }
    private void RequireBorrow(ReadBorrow borrow)
    { if (!ReferenceEquals(borrow.Owner, this) || !_borrows.Contains(borrow)) throw Closed(); }
    private void Return(ReadBorrow borrow)
    {
        lock (_gate) { if (!_borrows.Remove(borrow)) return; ReleaseIfUnborrowed(); }
    }
    private void ReleaseIfUnborrowed()
    {
        if (_opening || _validating != 0 || _publishing != 0 || _borrows.Count != 0 || !_revoked || _released) return;
        _released = true;
        bool failed = false;
        foreach (var registration in _registrations)
            try { registration.Unregister(); } catch { failed = true; }
        foreach (var lease in _leases.AsEnumerable().Reverse())
            try { lease.Dispose(); } catch { failed = true; }
        if (failed) throw new GateS2Exception("security_input_custody_cleanup_failed");
    }
    public void Dispose() { lock (_gate) { ObserveBreak(); ReleaseIfUnborrowed(); } }
    private static GateS2Exception Closed() => new("security_input_custody_closed");
    internal sealed class ReadBorrow(WitnessedSecurityCustodySession owner) : IDisposable
    {
        internal WitnessedSecurityCustodySession Owner => owner;
        internal HeldSecurityInputs Publish() => owner.Publish(this);
        public void Dispose() => owner.Return(this);
    }
    internal sealed class HeldSecurityInputs
    {
        private readonly WitnessedSecurityCustodySession _owner;
        internal string BindingSha256 { get; }
        internal int FileCount { get; }
        internal int NamespaceCount { get; }
        internal IReadOnlyList<string> Unresolved => WitnessedSecurityCatalog.Unresolved;
        internal WitnessedSecurityManifestGraph? ManifestGraph { get; }
        internal WitnessedSecurityLoaderInputs? LoaderInputs { get; }
        internal WitnessedSecurityPublisherPolicyInputs? PublisherPolicyInputs { get; }
        internal string ProducerSourceSha256 { get; }
        internal string BuilderSourceSha256 { get; }
        internal bool SourceBuildProvenanceVerified => false;
        internal HeldSecurityInputs(WitnessedSecurityCustodySession owner, string binding, int files, int namespaces,
            WitnessedSecurityManifestGraph? graph = null, string source = "", string builder = "", WitnessedSecurityLoaderInputs? loader = null,
            WitnessedSecurityPublisherPolicyInputs? publisher = null)
        { _owner = owner; BindingSha256 = binding; FileCount = files; NamespaceCount = namespaces;
            ManifestGraph = graph; ProducerSourceSha256 = source; BuilderSourceSha256 = builder; LoaderInputs = loader; PublisherPolicyInputs = publisher; }
        internal bool BelongsTo(WitnessedSecurityCustodySession owner) => ReferenceEquals(_owner, owner);
        public override string ToString() => nameof(HeldSecurityInputs);
    }
}
