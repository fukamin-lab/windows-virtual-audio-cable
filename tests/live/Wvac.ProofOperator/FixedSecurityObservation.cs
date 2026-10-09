using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace Wvac.ProofOperator;

// Association issued by this runner, not native-origin or protection against same-process tampering.
// The generic result constructor and binding callbacks cannot insert into these private registries.
internal sealed partial class FixedProcessRunner
{
    private readonly object _securityGate = new();
    private readonly ConditionalWeakTable<SecurityInvocation, SecurityState> _securityInvocations = new();
    private readonly ConditionalWeakTable<IFixedChildProcess, SecurityState> _securityChildren = new();

    internal SecurityInvocation CreateSecurityObservationInvocation(object custody, string custodySha256, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(custody);
        ArgumentNullException.ThrowIfNull(clock);
        if (!ContractPatterns.IsSha256(custodySha256)) throw new OperatorException(OperatorReason.ProcessRejected);
        var ticket = new SecurityInvocation(this);
        lock (_securityGate) _securityInvocations.Add(ticket, new(custody, custodySha256, clock));
        return ticket;
    }

    internal async ValueTask<ProcessExecutionResult> RunSecurityObservationAsync(SecurityInvocation ticket,
        CancellationToken cancellationToken)
    {
        SecurityState state;
        lock (_securityGate)
        {
            if (!_securityInvocations.TryGetValue(ticket, out state!) || state.Attempted || state.Revoked || state.Consumed)
                return Empty(ProcessExecutionStatus.Rejected);
            state.Attempted = true; // A failed start also permanently consumes the invocation.
        }
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, state.Revocation.Token);
        try { return await RunCoreAsync(state.Request, linked.Token, securityInvocation: ticket).ConfigureAwait(false); }
        finally
        {
            lock (_securityGate)
            {
                if (state.Process is not null) _securityChildren.Remove(state.Process);
                state.Process = null; state.Job = null; state.Binding = null;
            }
            CryptographicOperations.ZeroMemory(state.Request.Stdin);
            CryptographicOperations.ZeroMemory(state.Request.Secret);
        }
    }

    private bool BindSecurityChild(SecurityInvocation ticket, FixedProcessRequest request,
        IFixedProcessBindingLease binding, IFixedChildProcess process, IKillOnCloseJob job)
    {
        lock (_securityGate)
        {
            if (!_securityInvocations.TryGetValue(ticket, out var state) || !state.Attempted || state.Revoked ||
                state.Process is not null || !ReferenceEquals(state.Request, request) ||
                request.Operation != FixedProcessOperation.CollectWitnessedSecurityData || !FixedProcessCatalog.Validate(request))
                return false;
            var now = state.Clock.GetUtcNow();
            if (!ValidUtc(now)) return false;
            state.Started = now; state.Binding = binding; state.Process = process; state.Job = job;
            _securityChildren.Add(process, state);
            return true;
        }
    }

    private void RecordSecurityTerminal(IFixedChildProcess process, IKillOnCloseJob job,
        ProcessExecutionResult result, bool stoppedAndDrained, bool overflow)
    {
        lock (_securityGate)
        {
            if (!_securityChildren.TryGetValue(process, out var state) || state.Revoked ||
                !ReferenceEquals(state.Process, process) || !ReferenceEquals(state.Job, job) ||
                !stoppedAndDrained || overflow || !result.ProcessMayHaveRun || result.ExitCode != 0 ||
                result.StderrBytes != 0 || result.StderrSha256 != EmptySha256) return;
            var captured = state.Clock.GetUtcNow();
            if (!ValidUtc(captured) || captured <= state.Started) return;
            state.Bytes = result.Stdout.ToArray();
            state.Captured = captured; state.Result = result;
            state.ResultSha256 = StrictJson.Sha256Hex(JsonSerializer.SerializeToUtf8Bytes(new {
                domain = "WVAC_RUNNER_SECURITY_RESULT_V1", invocation = state.Id, custody = state.CustodySha256,
                operation = (int)state.Request.Operation, state.Request.Arguments, state.Started, state.Captured,
                stdoutBytes = state.Bytes.Length, stdoutSha256 = StrictJson.Sha256Hex(state.Bytes),
                result.Status, result.ExitCode, result.StderrBytes, result.StderrSha256,
                jobEmpty = true, exitObserved = true, streamsDrained = true }));
        }
    }

    private void SealSecurityObservation(SecurityInvocation? ticket, IFixedProcessBindingLease binding, ProcessExecutionResult result)
    {
        if (ticket is null) return;
        lock (_securityGate)
        {
            if (_securityInvocations.TryGetValue(ticket, out var state) && !state.Revoked &&
                ReferenceEquals(state.Binding, binding) && ReferenceEquals(state.Result, result) &&
                state.Bytes is not null && FixedProcessCatalog.Validate(state.Request)) state.Sealed = true;
        }
    }

    private SecurityObservation? ConsumeSecurityObservation(SecurityInvocation ticket, object custody, ProcessExecutionResult result)
    {
        lock (_securityGate)
        {
            if (!_securityInvocations.TryGetValue(ticket, out var state) || state.Consumed) return null;
            state.Consumed = true; // Wrong/foreign/mutated results cannot be repaired and resubmitted.
            byte[]? bytes = state.Bytes; state.Bytes = null;
            try
            {
                if (state.Revoked || !state.Sealed || bytes is null || !ReferenceEquals(state.Custody, custody) ||
                    !ReferenceEquals(state.Result, result) || result.Status != ProcessExecutionStatus.Completed || result.ExitCode != 0 ||
                    result.ProcessMayBeAlive || result.ExitDrainUncertain || !result.ProcessMayHaveRun ||
                    result.StderrBytes != 0 || result.StderrSha256 != EmptySha256 ||
                    result.StdoutBytes != bytes.Length || result.StdoutSha256 != StrictJson.Sha256Hex(bytes) ||
                    !result.Stdout.AsSpan().SequenceEqual(bytes)) return null;
                return new(state.Id, state.CustodySha256, state.ResultSha256, state.Started, state.Captured, bytes.ToArray());
            }
            finally { if (bytes is not null) CryptographicOperations.ZeroMemory(bytes); state.Result = null; }
        }
    }

    private void RevokeSecurityInvocation(SecurityInvocation ticket)
    {
        SecurityState? state;
        lock (_securityGate)
        {
            if (!_securityInvocations.TryGetValue(ticket, out state)) return;
            state.Revoked = true;
            if (state.Bytes is not null) CryptographicOperations.ZeroMemory(state.Bytes);
            state.Bytes = null; state.Result = null;
        }
        _ = state.Revocation.CancelAsync();
    }
    private static bool ValidUtc(DateTimeOffset value) => value.Offset == TimeSpan.Zero && value != DateTimeOffset.MinValue;

    internal sealed class SecurityInvocation(FixedProcessRunner owner) : IDisposable
    {
        internal SecurityObservation? Consume(object custody, ProcessExecutionResult result) =>
            owner.ConsumeSecurityObservation(this, custody, result);
        public void Dispose() => owner.RevokeSecurityInvocation(this);
        public override string ToString() => nameof(SecurityInvocation);
    }
    internal sealed class SecurityObservation(string id, string custody, string result, DateTimeOffset started,
        DateTimeOffset captured, byte[] bytes) : IDisposable
    {
        internal string InvocationId { get; } = id;
        internal string CustodySha256 { get; } = custody;
        internal string ResultSha256 { get; } = result;
        internal DateTimeOffset StartedAtUtc { get; } = started;
        internal DateTimeOffset CapturedAtUtc { get; } = captured;
        internal byte[] Bytes { get; } = bytes;
        public void Dispose() => CryptographicOperations.ZeroMemory(Bytes);
        public override string ToString() => nameof(SecurityObservation);
    }
    private sealed class SecurityState(object custody, string digest, TimeProvider clock)
    {
        internal readonly object Custody = custody;
        internal readonly string CustodySha256 = digest, Id = Guid.NewGuid().ToString("D");
        internal readonly TimeProvider Clock = clock;
        internal readonly FixedProcessRequest Request = FixedProcessCatalog.Create(FixedProcessOperation.CollectWitnessedSecurityData);
        internal readonly CancellationTokenSource Revocation = new();
        internal bool Attempted, Revoked, Consumed, Sealed;
        internal IFixedChildProcess? Process;
        internal IKillOnCloseJob? Job;
        internal IFixedProcessBindingLease? Binding;
        internal ProcessExecutionResult? Result;
        internal byte[]? Bytes;
        internal DateTimeOffset Started, Captured;
        internal string ResultSha256 = "";
    }
}
