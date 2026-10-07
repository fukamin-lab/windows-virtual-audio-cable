using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// A current observation of custody, not approval, source/build provenance or signature proof.
internal sealed class WitnessedProcessCatalog : IFixedProcessLocationResolver
{
    internal const string Domain = "WVAC_WITNESSED_FIRST_SOUND_PROCESS_CUSTODY_V2";
    private readonly FixedProcessLocation _location;
    internal IReadOnlyList<FixedBindingPath> Paths { get; }
    private WitnessedProcessCatalog(string root, string dotnetRoot, IReadOnlyList<FixedBindingPath> paths)
    {
        Paths = paths;
        string systemRoot = Path.GetDirectoryName(Environment.SystemDirectory)!;
        _location = new(Path.GetFullPath(Path.Combine(root, "tests/live/Wvac.LiveAudio/bin/Release/net10.0-windows10.0.26100.0/win-x64/Wvac.LiveAudio.exe")),
            root, new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(StringComparer.Ordinal)
            { ["DOTNET_ROOT_X64"] = dotnetRoot, ["SystemRoot"] = systemRoot, ["WINDIR"] = systemRoot }));
    }
    internal static WitnessedProcessCatalog Current(string root, WitnessedModuleAssociation modules)
    {
        string dotnet = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet");
        IReadOnlyList<FixedBindingPath> raw;
        try { raw = ProductionFixedProcessBindingCatalog.CreateWitnessedFirstSoundClosure(root, dotnet).Concat(modules.Paths).ToArray(); }
        catch (OperatorException) { throw new GateS2Exception("witnessed_process_catalog_rejected"); }
        // Exactly one namespace lease per physical directory, with continuous revalidation.
        var paths = raw.Select(path => path.Kind == FixedBindingPathKind.OutputDirectoryMembership
            ? new FixedBindingPath(path.LogicalId, path.Path, FixedBindingPathKind.ExactDirectoryMembership,
                raw.Single(x => x.Path == path.Path && x.Kind == FixedBindingPathKind.ExactDirectoryMembership)
                    .ExpectedMembershipSha256) : path)
            .DistinctBy(path => (path.Path, path.Kind)).OrderBy(path => path.LogicalId, StringComparer.Ordinal).ToArray();
        return new(root, dotnet, paths);
    }
    internal static WitnessedProcessCatalog Software(string root, RecoveryCardStore store, WitnessedModuleAssociation modules)
    {
        RequireSoftwareRoot(root, store);
        string output = Path.Combine(root, "tests/live/Wvac.LiveAudio/bin/Release/net10.0-windows10.0.26100.0/win-x64");
        return new(root, Path.Combine(root, "software-dotnet"), [
            new("witnessed/software/namespace", output, FixedBindingPathKind.ExactDirectoryMembership,
                WindowsFixedFileIdentityReader.ComputeExactDirectoryMembershipSha256(new[] {
                    ("Wvac.LiveAudio.exe", false), ("Wvac.LiveAudio.dll", false) })),
            new("witnessed/software/apphost", Path.Combine(output, "Wvac.LiveAudio.exe"), FixedBindingPathKind.File),
            new("witnessed/software/assembly", Path.Combine(output, "Wvac.LiveAudio.dll"), FixedBindingPathKind.File),
            .. modules.Paths,
        ]);
    }
    internal static void RequireSoftwareRoot(string root, RecoveryCardStore store)
    {
        string temp = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        string full = Path.GetFullPath(root);
        if (!store.IsSyntheticTestStore || !full.StartsWith(temp, StringComparison.OrdinalIgnoreCase) ||
            !Path.GetRelativePath(temp, full).Split(Path.DirectorySeparatorChar)[0].StartsWith("wvac-s2-synthetic-", StringComparison.Ordinal))
            throw new GateS2Exception("unsafe_synthetic_root");
    }
    public FixedProcessLocation Resolve(FixedProcessOperation operation, FixedExecutable executable) =>
        operation == FixedProcessOperation.LiveAudioFirstSound && executable == FixedExecutable.LiveAudio
        ? _location : throw new GateS2Exception("witnessed_process_operation_forbidden");
}

// Owns candidate and process resources for the entire invocation. Production prepare deliberately
// cannot mint an executable token. The only token issuer is scoped to a synthetic temp store.
internal sealed class WitnessedProcessSession : IFirstSoundSoftwareSession, IFixedProcessLocationResolver,
    IFixedProcessBindingVerifier, IDisposable
{
    private readonly object _gate = new();
    private readonly WitnessedArtifactCandidate _candidate;
    private readonly WitnessedProcessCatalog _catalog;
    private readonly WitnessedModuleAssociation _modules;
    private int _ownershipReaders;
    private readonly List<IFixedFileIdentityLease> _leases;
    private readonly IFixedProcessRunner _runner;
    private readonly bool _software;
    private readonly CancellationTokenSource _break = new();
    private readonly TaskCompletionSource _breakTask = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly List<CancellationTokenRegistration> _registrations = [];
    private readonly string _binding;
    private readonly string _candidateBinding;
    private readonly WitnessedToolingSource _tooling;
    private SoftwareToken? _token;
    private FixedProcessRequest? _activeRequest;
    private bool _consumed, _inFlight, _acquired, _revoked, _disposed, _released, _quarantined;
    private bool _beforeConfirmed, _afterConfirmed, _postChildReadOnly, _childMayHaveRun;
    private static readonly object QuarantineGate = new();
    private static readonly List<WitnessedProcessSession> Quarantine = [];

    private WitnessedProcessSession(WitnessedArtifactCandidate candidate, WitnessedProcessCatalog catalog,
        List<IFixedFileIdentityLease> leases, WitnessedModuleAssociation modules, bool software, IFixedProcessRunner? runner)
    {
        _candidate = candidate; _catalog = catalog; _leases = leases; _modules = modules; _software = software;
        _tooling = candidate.ToolingSource; _candidateBinding = candidate.BindingSha256;
        _binding = WitnessedRecoveryCodec.Digest(new {
            domain = WitnessedProcessCatalog.Domain, tooling = _tooling, candidateBinding = _candidateBinding,
            modules = modules.Descriptors.OrderBy(x => x.Role, StringComparer.Ordinal)
                .Select(x => new { x.Role, x.AssemblyName, x.Mvid }).ToArray(),
            identities = leases.OrderBy(x => x.Identity.LogicalId, StringComparer.Ordinal).Select(x => new {
                x.Identity.LogicalId, kind = (int)x.Identity.Kind, x.Identity.VolumeSerialNumber,
                x.Identity.FileIndex, x.Identity.Length, x.Identity.LastWriteFileTime, x.Identity.Attributes, x.Identity.Sha256,
            }).ToArray(),
        });
        _runner = runner ?? new FixedProcessRunner(this, this, new WindowsFixedChildProcessFactory(),
            new WindowsKillOnCloseJobFactory(), new SystemProcessRunnerClock());
        foreach (var lease in AllLeases)
            _registrations.Add(lease.BreakCancellationToken.UnsafeRegister(
                static state => ((WitnessedProcessSession)state!).ObserveBreak(), this));
        try { RequireCurrent(); }
        catch { foreach (var registration in _registrations) registration.Unregister(); throw; }
    }
    private IEnumerable<IFixedFileIdentityLease> AllLeases => _candidate.ProcessCustodyLeases.Concat(_leases);
    internal static WitnessedProcessSession PrepareCurrent(string root, WitnessedToolingSource expected,
        WitnessedToolingSource observed, WitnessedNamespaceDiagnostics? diagnostics = null)
    {
        string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        string expectedAssemblyRoot = Path.GetFullPath(Path.Combine(full,
            "tests/live/Wvac.FirstSoundGateS2/bin/Release/net10.0-windows10.0.26100.0/win-x64"));
        if (!OperatingSystem.IsWindows() || !string.Equals(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory),
                expectedAssemblyRoot, StringComparison.Ordinal))
            throw new GateS2Exception("witnessed_process_running_root_mismatch");
        return Open(WitnessedArtifactCandidate.OpenCurrent(full, expected, observed, diagnostics),
            modules => WitnessedProcessCatalog.Current(full, modules), () => WitnessedModuleAssociation.Current(full),
            new WitnessedCandidateIdentityReader(diagnostics), false, null, diagnostics);
    }
    internal static WitnessedProcessSession PrepareForSoftwareVerification(string root, RecoveryCardStore store,
        WitnessedToolingSource tooling, IFixedFileIdentityReader candidateReader,
        IFixedFileIdentityReader processReader, IFixedProcessRunner runner,
        WitnessedNamespaceDiagnostics? diagnostics = null,
        IReadOnlyList<WitnessedModuleDescriptor>? moduleDescriptors = null)
    {
        WitnessedProcessCatalog.RequireSoftwareRoot(root, store);
        return Open(WitnessedArtifactCandidate.OpenForSoftwareVerification(root, store, tooling, tooling, candidateReader, diagnostics),
            modules => WitnessedProcessCatalog.Software(root, store, modules),
            () => WitnessedModuleAssociation.ForSoftwareVerification(root, store, moduleDescriptors),
            processReader, true, runner, diagnostics);
    }
    // Private construction callback only; neither command, action nor catalog is caller-selected.
    private static WitnessedProcessSession Open(WitnessedArtifactCandidate candidate,
        Func<WitnessedModuleAssociation, WitnessedProcessCatalog> createCatalog,
        Func<WitnessedModuleAssociation> createModules, IFixedFileIdentityReader reader, bool software, IFixedProcessRunner? runner,
        WitnessedNamespaceDiagnostics? diagnostics)
    {
        List<IFixedFileIdentityLease> leases = [];
        diagnostics?.Mark(NamespaceObservationStage.ProcessOpen);
        try
        {
            var modules = createModules();
            var catalog = createCatalog(modules);
            foreach (var path in catalog.Paths.OrderBy(x => x.Kind == FixedBindingPathKind.ExactDirectoryMembership ? 0 : 1))
            {
                IFixedFileIdentityLease lease;
                try { lease = reader.OpenVerified(path); }
                catch (OperatorException) { throw new GateS2Exception("witnessed_process_identity_rejected:" + path.LogicalId); }
                leases.Add(lease);
                var identity = lease.Identity;
                if (identity.LogicalId != path.LogicalId || identity.Kind != path.Kind ||
                    (identity.Attributes & (uint)FileAttributes.ReparsePoint) != 0 ||
                    ((identity.Attributes & (uint)FileAttributes.Directory) != 0) != (path.Kind != FixedBindingPathKind.File) ||
                    (path.ExpectedMembershipSha256 is string membership && identity.Sha256 != membership) ||
                    !lease.ConfirmCurrent()) throw new GateS2Exception("witnessed_process_identity_invalid");
            }
            diagnostics?.Mark(NamespaceObservationStage.ProcessConfirm);
            modules.RequireHeldMetadata(leases, () => {
                candidate.RequireCurrent();
                foreach (var lease in leases)
                    if (lease.IsBreakRequested || !lease.ConfirmCurrent())
                        throw new GateS2Exception("witnessed_module_custody_invalid");
            });
            return new(candidate, catalog, leases, modules, software, runner);
        }
        catch
        {
            diagnostics?.Capture(candidate.ProcessCustodyLeases.Concat(leases));
            foreach (var lease in leases.AsEnumerable().Reverse()) lease.Dispose();
            candidate.Dispose(); throw;
        }
    }
    public string PinSetSha256 { get { lock (_gate) { RequireCurrent(); return _binding; } } }
    internal (WitnessedToolingSource Tooling, string Candidate, string Process) PreparationBinding
    { get { lock (_gate) { RequireOwnershipPhase(heldReader: false); return (_tooling, _candidateBinding, _binding); } } }
    internal void CaptureNamespaceDiagnostics(WitnessedNamespaceDiagnostics diagnostics)
    { lock (_gate) { diagnostics.Mark(NamespaceObservationStage.Readback); diagnostics.Capture(AllLeases); } }
    internal object CurrentReadback(WitnessedNamespaceDiagnostics diagnostics)
    {
        lock (_gate)
        {
            diagnostics.Mark(NamespaceObservationStage.Readback);
            diagnostics.Capture(AllLeases);
            // A completion seen during collection must pass the existing custody check again.
            // Diagnostics never create their own admission rule or repair a revoked session.
            RequireCurrent();
            return new { custody = PublicDetails, namespaceDiagnostics = diagnostics.PublicDetails };
        }
    }
    internal object PublicDetails { get { lock (_gate) { RequireCurrent(); return new {
        code = WitnessedProcessCatalog.Domain, processBindingSha256 = PinSetSha256,
        candidateBindingSha256 = _candidateBinding, toolingSourceCommit = _tooling.Commit, toolingSourceTree = _tooling.Tree,
        processFileCount = _leases.Count(x => x.Identity.Kind == FixedBindingPathKind.File),
        namespaceCount = _leases.Count(x => x.Identity.Kind == FixedBindingPathKind.ExactDirectoryMembership),
        liveAdmission = false, approvalIssued = false, childMayHaveRun = _childMayHaveRun || _inFlight,
        executionConsumed = _consumed, custodyPhase = _inFlight ? "in_flight" :
            _postChildReadOnly ? "post_child_read_only" : "prepared",
        moduleFileAssociation = "path_and_mvid", moduleScope = "four_product_assemblies", moduleCount = 4,
        loadedImageBytesVerified = false, sourceBuildProvenanceVerified = false, signatureVerified = false,
    }; } } }
    internal void ArmForSoftwareVerification(RecoveryCardStore store, WitnessedFirstSoundBinding binding)
    {
        lock (_gate)
        {
            if (!_software || !store.IsSyntheticTestStore || _token is not null || _consumed)
                throw new GateS2Exception("witnessed_process_admission_unavailable");
            RequireCurrent();
            var card = store.Load(binding.RunId); binding.RequireCard(card);
            bool matches = card.IsWitnessed && card.ConsumeWitnessedRecoveryState(state =>
                state.Payload.CandidateBindingSha256 == _candidateBinding && state.Payload.ProcessBindingSha256 == _binding);
            if (!matches || binding.SourceCommit != _tooling.Commit || binding.SourceTree != _tooling.Tree ||
                binding.ProcessPinSetSha256 != _binding) throw new GateS2Exception("witnessed_process_binding_mismatch");
            _token = new(store, binding, _candidateBinding, _binding);
        }
    }
    public FixedProcessLocation Resolve(FixedProcessOperation operation, FixedExecutable executable) => _catalog.Resolve(operation, executable);
    public IFixedProcessBindingLease? TryAcquire(FixedProcessRequest request, FixedProcessLocation location)
    {
        lock (_gate)
        {
            if (!_inFlight || _acquired || !ReferenceEquals(request, _activeRequest) || _revoked) return null;
            var expected = Resolve(request.Operation, request.Executable);
            if (location.FileName != expected.FileName || location.WorkingDirectory != expected.WorkingDirectory ||
                !location.Environment.OrderBy(x => x.Key).SequenceEqual(expected.Environment.OrderBy(x => x.Key))) return null;
            RequireCurrent(); _acquired = true;
            return new InvocationLease(this);
        }
    }
    public async ValueTask<ProcessExecutionResult> RunAsync(FixedProcessRequest request, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (_disposed || _revoked || _consumed || _inFlight) return Reject(request);
            _consumed = true;
            // A launch attempt cannot overlap acquisition or an existing reader's capture.
            // The attempt remains consumed; do not wait, retry or release somebody else's borrow.
            if (_token is null || _ownershipReaders != 0) { _revoked = true; return Reject(request); }
            try { RequireCurrent(); _token.Require(request); }
            catch { _revoked = true; return Reject(request); }
            _activeRequest = request; _inFlight = true;
        }
        try
        {
            var result = await _runner.RunAsync(request, cancellationToken).ConfigureAwait(false);
            lock (_gate)
            {
                _childMayHaveRun |= result.ProcessMayHaveRun;
                bool stopped = FirstSoundProcessStopObservation.IsStopped(result);
                if (result.ProcessMayBeAlive || result.ExitDrainUncertain ||
                    (result.ProcessMayHaveRun && !stopped)) QuarantineResources();
                if (!_acquired || !_beforeConfirmed || !_afterConfirmed || _revoked) {
                    _revoked = true;
                    result.Dispose();
                    return Reject(request, result.ProcessMayBeAlive, result.ExitDrainUncertain, result.ProcessMayHaveRun);
                }
                if (stopped)
                {
                    try { RequireCurrent(); }
                    catch {
                        result.Dispose();
                        return Reject(request, result.ProcessMayBeAlive, result.ExitDrainUncertain, result.ProcessMayHaveRun);
                    }
                    // Retain the same held custody for existing readers only. Never restore revocation.
                    _postChildReadOnly = true;
                }
                else _revoked = true;
                return result;
            }
        }
        catch { lock (_gate) { QuarantineResources(); } throw; }
        finally
        {
            CryptographicOperations.ZeroMemory(request.Stdin); CryptographicOperations.ZeroMemory(request.Secret);
            lock (_gate) {
                _inFlight = false; _activeRequest = null;
                if (!_postChildReadOnly) _revoked = true;
                if (_disposed) ReleaseResources();
            }
        }
    }
    private void RequireCurrent()
    {
        if (_disposed || _released || _quarantined) throw new GateS2Exception("witnessed_process_custody_invalid");
        if (_revoked) throw new GateS2Exception("witnessed_process_custody_invalid:revoked:" +
            (AllLeases.FirstOrDefault(x => x.IsBreakRequested)?.Identity.LogicalId ?? "unknown"));
        try
        {
            _modules.RequireLoadedCurrent();
            _candidate.RequireCurrent();
            foreach (var lease in AllLeases)
                if (lease.IsBreakRequested || !lease.ConfirmCurrent())
                    throw new GateS2Exception("witnessed_process_custody_invalid:" + lease.Identity.LogicalId);
            // A later confirmation may synchronously revoke an already checked lease/session.
            // Never publish after that reentrant invalidation, or a break queued behind this gate.
            if (_revoked || _disposed || _released || _quarantined || AllLeases.Any(x => x.IsBreakRequested))
                throw new GateS2Exception("witnessed_process_custody_invalid:terminal_recheck");
        }
        catch { ObserveBreak(); throw; }
    }
    private void ObserveBreak()
    {
        lock (_gate) { _revoked = true; }
        _breakTask.TrySetResult();
        try { _break.Cancel(); } catch (ObjectDisposedException) { }
    }
    private void QuarantineResources()
    {
        _revoked = true;
        if (_quarantined) return;
        _quarantined = true;
        lock (QuarantineGate) { Quarantine.Add(this); }
    }
    public void Dispose()
    {
        lock (_gate) { if (_disposed) return; _disposed = true; _revoked = true; if (!_inFlight) ReleaseResources(); }
        _breakTask.TrySetResult();
        try { _break.Cancel(); } catch (ObjectDisposedException) { }
    }
    private void ReleaseResources()
    {
        if (_released || _quarantined || _inFlight || _ownershipReaders != 0) return;
        _released = true;
        foreach (var registration in _registrations) registration.Unregister();
        foreach (var lease in _leases.AsEnumerable().Reverse()) lease.Dispose();
        _candidate.Dispose();
        // Keep the aggregate token valid for a concurrently finishing runner/Dispose.
    }
    // Read-only native capture borrows actual session custody, never a caller digest or token.
    internal OwnershipBorrow BorrowForOwnership(bool native)
    {
        return new OwnershipBorrow(this, native, heldReader: false);
    }
    internal OwnershipBorrow BorrowForHeldOwnershipRead(bool native) => new(this, native, heldReader: true);
    private void RequireOwnershipPhase(bool heldReader)
    {
        if (_inFlight || (_consumed && (!heldReader || !_postChildReadOnly)))
            throw new GateS2Exception("witnessed_ownership_process_phase_invalid");
        RequireCurrent();
    }
    internal sealed class OwnershipBorrow : IDisposable
    {
        private readonly WitnessedProcessSession _owner;
        private readonly bool _heldReader;
        private bool _disposed;
        internal OwnershipBorrow(WitnessedProcessSession owner, bool native, bool heldReader)
        {
            _owner = owner; _heldReader = heldReader;
            lock (owner._gate)
            {
                if (owner._software == native) throw new GateS2Exception("witnessed_ownership_process_origin_invalid");
                owner.RequireOwnershipPhase(heldReader); owner._ownershipReaders++;
            }
        }
        internal T Publish<T>(Func<T> create)
        {
            lock (_owner._gate)
            {
                if (_disposed) throw new GateS2Exception("witnessed_ownership_borrow_disposed");
                _owner.RequireOwnershipPhase(_heldReader);
                T result = create();
                _owner.RequireOwnershipPhase(_heldReader);
                return result;
            }
        }
        internal void RequireCurrent() => Publish(() => true);
        public void Dispose()
        {
            lock (_owner._gate)
            {
                if (_disposed) return;
                _disposed = true; _owner._ownershipReaders--;
                if (_owner._disposed) _owner.ReleaseResources();
            }
        }
    }
    private static ProcessExecutionResult Reject(FixedProcessRequest request, bool alive = false, bool uncertain = false, bool mayHaveRun = false)
    {
        CryptographicOperations.ZeroMemory(request.Stdin); CryptographicOperations.ZeroMemory(request.Secret);
        string empty = RecoveryCard.Sha256Hex([]);
        return new(ProcessExecutionStatus.Rejected, null, [], 0, empty, 0, empty, alive, uncertain, mayHaveRun);
    }
    private sealed record SoftwareToken(RecoveryCardStore Store, WitnessedFirstSoundBinding Binding, string Candidate, string Process)
    {
        internal void Require(FixedProcessRequest request)
        {
            var card = Store.Load(Binding.RunId); Binding.RequireCard(card);
            if (!card.IsWitnessed || card.Payload.ForwardClosed || card.Payload.Steps[5].State != RecoveryCard.Started ||
                card.Payload.Steps.Take(5).Any(x => x.State != RecoveryCard.Completed) ||
                card.Payload.Steps.Skip(6).Any(x => x.State != RecoveryCard.NotStarted) ||
                request.Operation != FixedProcessOperation.LiveAudioFirstSound || !FixedProcessCatalog.Validate(request) ||
                !card.ConsumeWitnessedRecoveryState(state => state.Payload.CandidateBindingSha256 == Candidate &&
                    state.Payload.ProcessBindingSha256 == Process && state.Evidence.GetValueOrDefault("driver_install")?.Driver is { } driver &&
                    driver.DeviceInstanceId == Binding.DeviceInstanceId && driver.PublishedInf == Binding.PublishedInf))
                throw new GateS2Exception("witnessed_process_started_context_required");
            using var wire = JsonDocument.Parse(request.Stdin);
            var selector = wire.RootElement;
            if (selector.GetProperty("runId").GetString() != Binding.RunId ||
                selector.GetProperty("deviceInstanceId").GetString() != Binding.DeviceInstanceId ||
                selector.GetProperty("publishedInf").GetString() != Binding.PublishedInf)
                throw new GateS2Exception("witnessed_process_selector_mismatch");
        }
    }
    private sealed class InvocationLease(WitnessedProcessSession owner) : IFixedProcessBindingLease
    {
        private bool _before, _after, _disposed;
        public Task BreakRequested => owner._breakTask.Task;
        public CancellationToken BreakCancellationToken => owner._break.Token;
        public bool ConfirmBeforeExecution() => Confirm(before: true);
        public bool ConfirmAfterExecution() => Confirm(before: false);
        private bool Confirm(bool before)
        {
            lock (owner._gate)
            {
                if (_disposed || !owner._inFlight ||
                    (before ? _before : !_before || !owner._beforeConfirmed || _after))
                { owner._revoked = true; return false; }
                if (before) _before = true; else _after = true;
                try {
                    owner.RequireCurrent();
                    if (before) owner._beforeConfirmed = true; else owner._afterConfirmed = true;
                    return true;
                } catch { return false; }
            }
        }
        public void ReportBreakContainment(bool processTreeStopped)
        { if (!processTreeStopped) lock (owner._gate) { owner.QuarantineResources(); } }
        public void Dispose()
        {
            lock (owner._gate) {
                if (_disposed) return; _disposed = true;
                if (!_before || !_after || !owner._beforeConfirmed || !owner._afterConfirmed) owner._revoked = true;
            }
            // Session owns custody; runner result is required even if no namespace break occurred.
        }
    }
}
