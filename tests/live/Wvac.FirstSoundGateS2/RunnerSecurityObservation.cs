using System.Runtime.CompilerServices;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

internal sealed partial class SoftwareSecurityObservationCollector
{
    private RunnerSecurityReadbackPort? _runnerPort;
    private SoftwareSecurityObservationPair? _issuedPair;
    private bool _recordPending, _publishing, _disposed;

    // Source integration seam only. No production composition or native preparation is enabled.
    internal static SoftwareSecurityObservationCollector ForRunnerSoftwareVerification(RecoveryCardStore store,
        WitnessedSecurityCustodySession custody, WitnessedArtifactCandidate candidate,
        IFixedChildProcessFactory processes, IKillOnCloseJobFactory jobs,
        IProcessRunnerClock processClock, TimeProvider clock)
    {
        if (!store.IsSyntheticTestStore || !custody.IsSoftware) throw new GateS2Exception("unsafe_synthetic_root");
        var port = new RunnerSecurityReadbackPort(custody, candidate, processes, jobs, processClock, clock);
        return new(store, port, clock) { _runnerPort = port };
    }

    internal RecordedSecurityObservations Record(SoftwareSecurityObservationPair pair, SecurityObservationRecordStore records) =>
        records.Publish(this, pair);
    internal SecurityObservationRecordBinding RecordBinding => _runnerPort?.RecordBinding ?? throw Closed();

    internal T ConsumeRecordAttempt<T>(SoftwareSecurityObservationPair pair, Func<Action, T> publish)
    {
        lock (_gate)
        {
            if (_runnerPort is null || !_recordPending || !ReferenceEquals(_issuedPair, pair) ||
                _disposed || _inFlight || _quarantined || _released || _publishing) throw Closed();
            _recordPending = false; _publishing = true;
            void RequireCurrent()
            {
                if (_disposed || _quarantined || _released || !_runnerPort.Revalidate()) throw Closed();
                RequireFresh(pair.First, pair.Second, _clock.GetUtcNow());
                // Custody validation can synchronously reenter Dispose.
                if (_disposed || _quarantined || _released) throw Closed();
            }
            try { RequireCurrent(); T saved = publish(RequireCurrent); RequireCurrent(); return saved; }
            finally { _publishing = false; _issuedPair = null; ReleaseIfStopped(); }
        }
    }
}

// Pair-wide borrow; per-invocation binding disposal never releases it. Unknown stop retains it.
internal sealed class RunnerSecurityReadbackPort : ISoftwareSecurityReadbackPort,
    IFixedProcessBindingVerifier, IFixedProcessLocationResolver
{
    private readonly WitnessedSecurityCustodySession _custody;
    private readonly WitnessedSecurityCustodySession.ReadBorrow _borrow;
    private readonly WitnessedSecurityCustodySession.HeldSecurityInputs _inputs;
    private readonly WitnessedArtifactCandidate _candidate;
    internal SecurityObservationRecordBinding RecordBinding { get; }
    private readonly FixedProcessRunner _runner;
    private readonly TimeProvider _clock;
    private readonly ConditionalWeakTable<SoftwareSecurityObservationCollector.Invocation, FixedProcessRunner.SecurityInvocation> _tickets = new();
    private readonly List<FixedProcessRunner.SecurityInvocation> _owned = [];
    private int _calls;
    private bool _disposed, _quarantined;
    private static readonly object QuarantineGate = new();
    private static readonly List<RunnerSecurityReadbackPort> Quarantined = [];
    internal RunnerSecurityReadbackPort(WitnessedSecurityCustodySession custody, WitnessedArtifactCandidate candidate,
        IFixedChildProcessFactory processes,
        IKillOnCloseJobFactory jobs, IProcessRunnerClock processClock, TimeProvider clock)
    {
        _custody = custody; _candidate = candidate; _clock = clock; _borrow = custody.BeginObservationAttempt();
        try
        {
            _inputs = _borrow.Publish();
            RecordBinding = new(candidate.ToolingSource.Commit, candidate.ToolingSource.Tree, candidate.BindingSha256,
                _inputs.BindingSha256, _inputs.ProducerSourceSha256, _inputs.BuilderSourceSha256);
            _runner = new(this, this, processes, jobs, processClock);
        }
        catch { _borrow.Dispose(); throw; }
    }
    public bool Revalidate()
    {
        if (_disposed) return false;
        _candidate.RequireCurrent();
        return _custody.IsCurrentReadback(_inputs) && !_disposed;
    }
    public FixedProcessLocation Resolve(FixedProcessOperation operation, FixedExecutable executable)
    {
        if (operation != FixedProcessOperation.CollectWitnessedSecurityData || executable != FixedExecutable.WindowsPowerShell ||
            !Revalidate()) throw new GateS2Exception("security_runner_binding_closed");
        return _custody.GetterLocation();
    }
    public IFixedProcessBindingLease? TryAcquire(FixedProcessRequest request, FixedProcessLocation location)
    {
        if (request.Operation != FixedProcessOperation.CollectWitnessedSecurityData || !FixedProcessCatalog.Validate(request) ||
            !Revalidate()) return null;
        var expected = _custody.GetterLocation();
        if (location.FileName != expected.FileName || location.WorkingDirectory != expected.WorkingDirectory ||
            location.Environment.Count != expected.Environment.Count ||
            expected.Environment.Any(x => !location.Environment.TryGetValue(x.Key, out var value) || value != x.Value)) return null;
        return new Binding(this);
    }
    public async ValueTask<ProcessExecutionResult> CaptureAsync(SoftwareSecurityObservationCollector.Invocation invocation,
        CancellationToken cancellationToken)
    {
        if (++_calls > 2 || !Revalidate()) throw new GateS2Exception("security_runner_binding_closed");
        var ticket = _runner.CreateSecurityObservationInvocation(_inputs, _inputs.BindingSha256, _clock);
        _tickets.Add(invocation, ticket); _owned.Add(ticket);
        return await _runner.RunSecurityObservationAsync(ticket, cancellationToken).ConfigureAwait(false);
    }
    internal FixedProcessRunner.SecurityObservation? Consume(SoftwareSecurityObservationCollector.Invocation invocation,
        ProcessExecutionResult result)
    {
        if (!Revalidate() || !_tickets.TryGetValue(invocation, out var ticket)) return null;
        return ticket.Consume(_inputs, result);
    }
    internal void Quarantine()
    {
        lock (QuarantineGate)
        {
            if (_quarantined) return;
            _quarantined = true;
            Quarantined.Add(this); // Retain the borrow even after callers drop the failed collector.
        }
        _custody.QuarantineObservation();
    }
    public void Dispose()
    {
        if (_disposed || _quarantined) return;
        _disposed = true;
        foreach (var ticket in _owned) ticket.Dispose();
        _borrow.Dispose();
    }
    private sealed class Binding(RunnerSecurityReadbackPort owner) : IFixedProcessBindingLease
    {
        private bool _disposed, _before, _after;
        public Task BreakRequested => owner._custody.BreakRequested;
        public CancellationToken BreakCancellationToken => owner._custody.BreakCancellationToken;
        public bool ConfirmBeforeExecution()
        { if (_disposed || _before) return false; _before = true; return owner.Revalidate() && !_disposed; }
        public bool ConfirmAfterExecution()
        { if (_disposed || !_before || _after) return false; _after = true; return owner.Revalidate() && !_disposed; }
        public void ReportBreakContainment(bool processTreeStopped) { }
        public void Dispose() => _disposed = true;
    }
}
