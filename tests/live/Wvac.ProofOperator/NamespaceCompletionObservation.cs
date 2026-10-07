namespace Wvac.ProofOperator;

// Diagnostic observations only. No custody, signature, approval or execution capability.
internal sealed record NamespaceOplockOutput(ushort Version, ushort Length, uint OriginalLevel,
    uint NewLevel, uint Flags, uint AccessMode, ushort ShareMode);
internal sealed record NamespaceCompletionObservation(string Classification, bool ResultSucceeded,
    int? Win32Error, uint? ReturnedBytes, bool OutputVerified, uint? OriginalLevel, uint? NewLevel,
    uint? Flags, bool ModesVerified, uint? AccessMode, ushort? ShareMode)
{
    internal static readonly NamespaceCompletionObservation Unavailable = new(
        "capture_unavailable", false, null, null, false, null, null, null, false, null, null);

    internal static NamespaceCompletionObservation FromResult(bool succeeded, int? error,
        uint returnedBytes, int outputCapacity, NamespaceOplockOutput? output)
    {
        if (!succeeded)
            return new(error == 996 ? "signaled_io_incomplete" : "completion_error", false,
                error, null, false, null, null, null, false, null, null);
        // Header fields were initialized before the request. They alone prove nothing.
        bool valid = outputCapacity > 0 && returnedBytes == (uint)outputCapacity && output is not null &&
            output.Version == 1 && output.Length == outputCapacity;
        if (!valid)
            return new("completion_output_unverified", true, null, returnedBytes,
                false, null, null, null, false, null, null);
        bool modes = (output!.Flags & 2) != 0 && (output.OriginalLevel & 2) != 0 && (output.NewLevel & 2) == 0;
        return new("completion_output_verified", true, null, returnedBytes, true,
            output.OriginalLevel, output.NewLevel, output.Flags, modes,
            modes ? output.AccessMode : null, modes ? output.ShareMode : null);
    }
    public override string ToString() => nameof(NamespaceCompletionObservation);
}

internal interface INamespaceCompletionProbe
{
    NamespaceCompletionObservation Capture();
}

// Used by native callback AND polling. Every classification still publishes a break.
// The native owner protects borrowed buffers with its gate; this class stores managed copies only.
internal sealed class NamespaceBreakPublisher
{
    private readonly object _gate = new();
    private readonly TaskCompletionSource<bool> _break = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _cancellation = new();
    private NamespaceCompletionObservation? _completion;
    internal Task BreakRequested => _break.Task;
    internal CancellationToken BreakCancellationToken => _cancellation.Token;
    internal NamespaceCompletionObservation? Completion => Volatile.Read(ref _completion);

    internal void Observe(INamespaceCompletionProbe probe)
    {
        lock (_gate)
        {
            if (_break.Task.IsCompleted) return;
            try { Volatile.Write(ref _completion, probe.Capture()); }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            { Volatile.Write(ref _completion, NamespaceCompletionObservation.Unavailable with { }); }
            finally { _break.TrySetResult(true); }
        }
    }
    // Must be called outside the native owner's gate. No subscriber runs while buffers are locked.
    internal void Notify()
    {
        try { _cancellation.Cancel(); } catch { }
    }
    internal void DisposeToken() => _cancellation.Dispose();
}
