using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

internal static class NamespaceFixtureSelfTests
{
    internal static void Run()
    {
        Require(NamespaceFixture.IsCommand([NamespaceFixture.Command, "--explicit-opt-in"]));
        foreach (string[] args in new string[][] { [], [NamespaceFixture.Command], [NamespaceFixture.Command, "--explicit-opt-in", "C:/other"],
            [NamespaceFixture.Command, "--other"], ["selftest", "--explicit-opt-in"] }) Require(!NamespaceFixture.IsCommand(args));
        foreach (string mode in new[] { "idle", "baseline", "completed", "blocked", "undrained", "wait_throw" })
        {
            Operation operation = new(); Lease lease = new(operation, mode);
            Waiter waiter = new(lease, mode);
            if (mode == "completed") operation.Gate.SetResult(new("completed", true));
            if (mode == "wait_throw")
            {
                try { _ = NamespaceFixtureWindow.Observe(lease, operation, waiter); }
                catch (InvalidOperationException) { Require(lease.Disposed); continue; }
                throw new GateS2Exception("fixture_wait_failure_not_closed");
            }
            var result = NamespaceFixtureWindow.Observe(lease, mode == "idle" ? null : operation, waiter);
            Require(lease.Disposed && !lease.ReadAfterDispose);
            Require(result.OperationQueued == (mode is not "idle" and not "baseline"));
            Require(operation.Starts == (result.OperationQueued ? 1 : 0));
            Require(result.BreakBeforeOperation == (mode == "baseline"));
            Require(result.OperationCompletedWhileHeld == (mode == "completed"));
            Require(result.OperationDrainedAfterClose == (mode != "undrained"));
            Require(result.Action.State == (mode == "baseline" ? "not_started_baseline_break" :
                mode == "idle" ? "idle" : mode == "undrained" ? "drain_uncertain" : "completed"));
            if (mode is "baseline" or "blocked" or "completed")
                Require(ReferenceEquals(result.Completion, lease.First)); // Disposal overwrites fake record; copy must precede close.
            else Require(result.Completion is null);
        }
    }
    private sealed class Operation : INamespaceFixtureOperation
    {
        internal readonly TaskCompletionSource<FixtureActionResult> Gate = new();
        internal int Starts;
        public Task<FixtureActionResult> Start() { Starts++; return Gate.Task; }
    }
    private sealed class Lease(Operation operation, string mode) : IDirectoryNamespaceLease
    {
        internal readonly NamespaceCompletionObservation First = NamespaceCompletionObservation.FromResult(
            true, null, 24, 24, new(1, 24, 3, 0, 1, 0, 0));
        internal bool Broken, Disposed, ReadAfterDispose;
        private NamespaceCompletionObservation? _completion;
        internal void Break() { Broken = true; _completion = First; }
        public Task BreakRequested => Task.Delay(Timeout.Infinite);
        public CancellationToken BreakCancellationToken => CancellationToken.None;
        public bool IsBreakRequested => Broken;
        public NamespaceCompletionObservation? Completion
        { get { if (Disposed) { ReadAfterDispose = true; throw new InvalidOperationException(); } return _completion; } }
        public void Dispose()
        {
            Disposed = true; _completion = NamespaceCompletionObservation.Unavailable;
            if (mode == "blocked") operation.Gate.TrySetResult(new("completed"));
        }
    }
    private sealed class Waiter(Lease lease, string mode) : INamespaceFixtureWaiter
    {
        private int _calls;
        public bool WaitForBreak(IDirectoryNamespaceLease names, TimeSpan bound)
        {
            _calls++;
            if (mode == "wait_throw" && _calls == 2) throw new InvalidOperationException();
            if ((mode == "baseline" && _calls == 1) ||
                ((mode is "blocked" or "completed") && _calls == 2)) lease.Break();
            return names.IsBreakRequested;
        }
        public bool WaitForDrain(Task<FixtureActionResult> operation, TimeSpan bound) => operation.IsCompleted;
    }
    private static void Require(bool condition)
    { if (!condition) throw new GateS2Exception("namespace_fixture_model_failed"); }
}
