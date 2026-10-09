using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// FAKE protocol seam only. There is deliberately no production implementation or native issuer.
internal interface ISoftwareSecurityReadbackPort : IDisposable
{
    bool Revalidate();
    ValueTask<ProcessExecutionResult> CaptureAsync(SoftwareSecurityObservationCollector.Invocation invocation,
        CancellationToken cancellationToken);
}

internal sealed class SoftwareSecurityObservationPair
{
    internal sealed record Sample(string SampleId, DateTimeOffset StartedAtUtc, DateTimeOffset CapturedAtUtc,
        SecurityReadbackData Data, string? InvocationId = null, string? ResultSha256 = null, string? CustodySha256 = null)
    { public override string ToString() => nameof(Sample); }
    internal Sample First { get; }
    internal Sample Second { get; }
    internal bool NativeOrigin => false;
    internal bool RecoveryAccessProven => false;
    internal bool LiveAdmission => false;
    private SoftwareSecurityObservationPair(Sample first, Sample second) { First = first; Second = second; }
    internal static SoftwareSecurityObservationPair CreateForSoftwareVerification(RecoveryCardStore store,
        Sample first, Sample second)
    {
        if (!store.IsSyntheticTestStore) throw new GateS2Exception("unsafe_synthetic_root");
        return new(first, second);
    }
    public override string ToString() => nameof(SoftwareSecurityObservationPair);
}

// A single two-sample software attempt, independent of FirstSound execution/custody.
// A future native collector requires its own fixed getter/catalog/held dependency closure.
internal sealed partial class SoftwareSecurityObservationCollector : IDisposable
{
    private readonly object _gate = new();
    private readonly RecoveryCardStore _store;
    private readonly ISoftwareSecurityReadbackPort _port;
    private readonly TimeProvider _clock;
    private readonly CancellationTokenSource _captureRevocation = new();
    private bool _consumed, _revoked, _inFlight, _quarantined, _released;
    private Invocation? _active;
    private SoftwareSecurityObservationCollector(RecoveryCardStore store, ISoftwareSecurityReadbackPort port,
        TimeProvider clock) { _store = store; _port = port; _clock = clock; }
    internal static SoftwareSecurityObservationCollector ForSoftwareVerification(RecoveryCardStore store,
        ISoftwareSecurityReadbackPort port, TimeProvider clock)
    {
        if (!store.IsSyntheticTestStore) throw new GateS2Exception("unsafe_synthetic_root");
        return new(store, port, clock);
    }
    internal bool Quarantined { get { lock (_gate) return _quarantined; } }

    internal async ValueTask<SoftwareSecurityObservationPair> CaptureAsync(CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            if (_consumed || _revoked) throw Closed();
            _consumed = true; _inFlight = true;
        }
        using var linkedCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _captureRevocation.Token);
        cancellationToken = linkedCancellation.Token;
        try
        {
            var first = await CaptureOneAsync(cancellationToken).ConfigureAwait(false);
            lock (_gate)
            {
                CheckHeld(); RequireSampleFresh(first, _clock.GetUtcNow()); CheckOpen();
            }
            var second = await CaptureOneAsync(cancellationToken).ConfigureAwait(false);
            lock (_gate)
            {
                CheckHeld();
                RequireFresh(first, second, _clock.GetUtcNow());
                cancellationToken.ThrowIfCancellationRequested();
                // Revalidate may reenter Dispose; checking the terminal state after it is mandatory.
                CheckOpen();
                var pair = SoftwareSecurityObservationPair.CreateForSoftwareVerification(_store, first, second);
                if (_runnerPort is not null) { _issuedPair = pair; _recordPending = true; }
                return pair;
            }
        }
        catch
        {
            lock (_gate) _revoked = true;
            throw;
        }
        finally
        {
            lock (_gate)
            {
                _active?.Close(); _active = null; _inFlight = false;
                // Successful publication also permanently consumes this collector.
                if (_quarantined) _runnerPort?.Quarantine();
                _revoked = true; ReleaseIfStopped();
            }
        }
    }

    private async ValueTask<SoftwareSecurityObservationPair.Sample> CaptureOneAsync(CancellationToken cancellationToken)
    {
        Invocation invocation;
        DateTimeOffset started;
        lock (_gate)
        {
            CheckHeld(); cancellationToken.ThrowIfCancellationRequested();
            started = _clock.GetUtcNow(); RequireUtc(started);
            invocation = new(this); _active = invocation;
        }
        ProcessExecutionResult result;
        try { result = await _port.CaptureAsync(invocation, cancellationToken).ConfigureAwait(false); }
        catch
        {
            lock (_gate) { _quarantined = true; _revoked = true; }
            throw;
        }
        if (result is null)
        {
            lock (_gate) { _quarantined = true; _revoked = true; }
            throw Closed();
        }
        using (result)
        {
            lock (_gate)
            {
                if (_runnerPort is not null)
                {
                    FixedProcessRunner.SecurityObservation? issued;
                    try { issued = _runnerPort.Consume(invocation, result); }
                    catch { _quarantined = true; throw; }
                    using var observation = issued;
                    if (observation is null) { _quarantined = true; throw Closed(); }
                    cancellationToken.ThrowIfCancellationRequested();
                    CheckHeld();
                    var observedData = SecurityReadbackDecoder.Decode(observation.Bytes);
                    if (observedData.BootTimeUtc > observation.StartedAtUtc) throw Closed();
                    CheckHeld();
                    invocation.Close(); _active = null;
                    var runnerSample = new SoftwareSecurityObservationPair.Sample(Guid.NewGuid().ToString("D"),
                        observation.StartedAtUtc, observation.CapturedAtUtc, observedData,
                        observation.InvocationId, observation.ResultSha256, observation.CustodySha256);
                    RequireSampleFresh(runnerSample, _clock.GetUtcNow());
                    return runnerSample;
                }
                // A throw, survival or unsupported stop observation never releases held resources.
                bool stopped = FirstSoundProcessStopObservation.IsStopped(result);
                if ((!stopped && result.ProcessMayHaveRun) || result.ProcessMayBeAlive || result.ExitDrainUncertain)
                    _quarantined = true;
                if (result.Status != ProcessExecutionStatus.Completed || result.ExitCode != 0 || !stopped ||
                    result.StderrBytes != 0 || result.StderrSha256 != RecoveryCard.Sha256Hex([]) ||
                    result.StdoutBytes != result.Stdout.Length ||
                    result.StdoutSha256 != RecoveryCard.Sha256Hex(result.Stdout) || !invocation.Confirmed)
                    throw Closed();
                cancellationToken.ThrowIfCancellationRequested();
                CheckHeld();
                SecurityReadbackData data = SecurityReadbackDecoder.Decode(result.Stdout);
                DateTimeOffset captured = _clock.GetUtcNow(); RequireUtc(captured);
                if (captured <= started || data.BootTimeUtc > started) throw Closed();
                CheckHeld();
                invocation.Close(); _active = null;
                var sample = new SoftwareSecurityObservationPair.Sample(Guid.NewGuid().ToString("D"), started, captured, data);
                RequireSampleFresh(sample, captured);
                return sample;
            }
        }
    }
    private static void RequireFresh(SoftwareSecurityObservationPair.Sample first,
        SoftwareSecurityObservationPair.Sample second, DateTimeOffset now)
    {
        RequireUtc(now);
        RequireSampleFresh(first, now); RequireSampleFresh(second, now);
        if (first.SampleId == second.SampleId || second.CapturedAtUtc <= first.CapturedAtUtc ||
            second.StartedAtUtc < first.CapturedAtUtc || first.Data != second.Data ||
            now < second.CapturedAtUtc) throw Closed();
    }
    private static void RequireSampleFresh(SoftwareSecurityObservationPair.Sample sample, DateTimeOffset now)
    {
        RequireUtc(now);
        if (now < sample.CapturedAtUtc || now - sample.StartedAtUtc > TimeSpan.FromMinutes(5)) throw Closed();
    }
    private static void RequireUtc(DateTimeOffset value)
    { if (value.Offset != TimeSpan.Zero || value == DateTimeOffset.MinValue) throw Closed(); }
    private void CheckOpen() { if (_revoked || _released || _quarantined || !_inFlight) throw Closed(); }
    private void CheckHeld()
    {
        CheckOpen();
        if (!_port.Revalidate()) { _revoked = true; throw Closed(); }
        CheckOpen();
    }
    private void ReleaseIfStopped()
    {
        if (_inFlight || _quarantined || _released || _recordPending || _publishing) return;
        _released = true; _port.Dispose();
    }
    public void Dispose()
    {
        lock (_gate) { _disposed = true; _revoked = true; _recordPending = false; _active?.Close(); }
        // Synchronously propagate revocation through the runner's resume coordinator. It never
        // calls back into this collector; in-flight custody remains borrowed until its stop result.
        _captureRevocation.Cancel();
        lock (_gate) ReleaseIfStopped();
    }
    private static GateS2Exception Closed() => new("software_security_capture_closed");

    internal sealed class Invocation
    {
        private readonly SoftwareSecurityObservationCollector _owner;
        private int _before, _after;
        private bool _closed, _invalid;
        internal Invocation(SoftwareSecurityObservationCollector owner) => _owner = owner;
        internal bool ConfirmBefore()
        {
            lock (_owner._gate)
            {
                if (_closed || !ReferenceEquals(_owner._active, this) || ++_before != 1 || _after != 0)
                { _invalid = true; return false; }
                try { _owner.CheckHeld(); return true; }
                catch { _invalid = true; return false; }
            }
        }
        internal bool ConfirmAfter()
        {
            lock (_owner._gate)
            {
                if (_closed || !ReferenceEquals(_owner._active, this) || _before != 1 || ++_after != 1 || _invalid)
                { _invalid = true; return false; }
                try { _owner.CheckHeld(); return true; }
                catch { _invalid = true; return false; }
            }
        }
        internal bool Confirmed => !_closed && !_invalid && _before == 1 && _after == 1;
        internal void Close() => _closed = true;
    }
}
