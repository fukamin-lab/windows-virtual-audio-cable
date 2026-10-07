namespace Wvac.ProofOperator;

internal static class NamespaceCompletionSelfTests
{
    internal static void Run()
    {
        NamespaceOplockOutput raw = new(1, 24, 3, 1, 2, 0x80, 7);
        var incomplete = NamespaceCompletionObservation.FromResult(false, 996, 24, 24, raw);
        var cancelled = NamespaceCompletionObservation.FromResult(false, 995, 24, 24, raw);
        var unverified = NamespaceCompletionObservation.FromResult(true, 123, 0, 24, raw);
        var verified = NamespaceCompletionObservation.FromResult(true, 123, 24, 24, raw);
        Require(incomplete.Classification == "signaled_io_incomplete" && incomplete.Win32Error == 996 &&
            !incomplete.OutputVerified && incomplete.ReturnedBytes is null && incomplete.Flags is null);
        Require(cancelled.Classification == "completion_error" && cancelled.Win32Error == 995 &&
            cancelled.AccessMode is null);
        Require(unverified.Classification == "completion_output_unverified" && unverified.Win32Error is null &&
            unverified.ReturnedBytes == 0 && !unverified.OutputVerified && unverified.OriginalLevel is null);
        Require(verified.OutputVerified && verified.Win32Error is null && verified.ModesVerified &&
            verified.AccessMode == 0x80 && verified.ShareMode == 7);
        foreach (var invalid in new[] {
            NamespaceCompletionObservation.FromResult(true, null, 23, 24, raw),
            NamespaceCompletionObservation.FromResult(true, null, 25, 24, raw),
            NamespaceCompletionObservation.FromResult(true, null, 24, 24, raw with { Version = 2 }),
            NamespaceCompletionObservation.FromResult(true, null, 24, 24, raw with { Length = 23 }),
            NamespaceCompletionObservation.FromResult(true, null, 24, 24, null),
        }) Require(!invalid.OutputVerified && invalid.Flags is null && invalid.AccessMode is null);
        foreach (var withoutModes in new[] { raw with { Flags = 1 }, raw with { OriginalLevel = 1 }, raw with { NewLevel = 3 } })
        {
            var item = NamespaceCompletionObservation.FromResult(true, null, 24, 24, withoutModes);
            Require(item.OutputVerified && !item.ModesVerified && item.AccessMode is null && item.ShareMode is null);
        }
        foreach (var observation in new[] { incomplete, cancelled, unverified, verified })
        {
            NamespaceBreakPublisher publisher = new();
            Probe probe = new(observation);
            bool notificationOrdered = false;
            using var registered = publisher.BreakCancellationToken.Register(() =>
                notificationOrdered = publisher.BreakRequested.IsCompleted &&
                    ReferenceEquals(publisher.Completion, observation));
            Require(publisher.Completion is null && !publisher.BreakRequested.IsCompleted);
            publisher.Observe(probe);
            Require(publisher.BreakRequested.IsCompleted && !publisher.BreakCancellationToken.IsCancellationRequested &&
                ReferenceEquals(publisher.Completion, observation));
            publisher.Notify();
            Require(notificationOrdered && publisher.BreakCancellationToken.IsCancellationRequested);
            // Poll/callback races and later cancellation cannot replace the first observation.
            Parallel.Invoke(() => publisher.Observe(probe), () => publisher.Observe(new Probe(cancelled)));
            Require(probe.Calls == 1 && ReferenceEquals(publisher.Completion, observation));
            publisher.DisposeToken();
            Require(ReferenceEquals(publisher.Completion, observation));
        }
        NamespaceBreakPublisher failure = new();
        failure.Observe(new Probe(null)); failure.Notify();
        Require(failure.BreakRequested.IsCompleted && failure.BreakCancellationToken.IsCancellationRequested &&
            failure.Completion?.Classification == "capture_unavailable");
        failure.DisposeToken();
        NamespaceBreakPublisher secondFailure = new();
        secondFailure.Observe(new Probe(null));
        Require(!ReferenceEquals(secondFailure.Completion, failure.Completion));
        secondFailure.DisposeToken();
    }
    private sealed class Probe(NamespaceCompletionObservation? result) : INamespaceCompletionProbe
    {
        internal int Calls;
        public NamespaceCompletionObservation Capture()
        { Calls++; return result ?? throw new InvalidOperationException("synthetic_completion_failure"); }
    }
    private static void Require(bool condition)
    { if (!condition) throw new InvalidOperationException("namespace_completion_selftest_failed"); }
}
