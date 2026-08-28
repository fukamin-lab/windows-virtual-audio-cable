using System.Security.Cryptography;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal interface ITrialSession : IAsyncDisposable
{
    ValueTask<TrialObserverReadyEvidenceV2> StartObserverAsync(
        CancellationToken cancellationToken);

    ValueTask<TrialVerifyEvidenceV2> RunVerifyOnceAsync(
        CancellationToken cancellationToken);

    ValueTask<TrialObserverCompleteEvidenceV2> CompleteObserverAsync(
        CancellationToken cancellationToken);

    ValueTask<bool> AbortAndDrainAsync();
}

internal interface ITrialSessionFactory
{
    ValueTask<ITrialSession?> OpenAsync(
        ReceiptOperatorFacade receiptAuthority,
        string expectedPinSetSha256,
        CancellationToken cancellationToken);
}

internal sealed class ProductionTrialSessionFactory : ITrialSessionFactory
{
    private int _openAttempted;

    public async ValueTask<ITrialSession?> OpenAsync(
        ReceiptOperatorFacade receiptAuthority,
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(receiptAuthority);
        if (Interlocked.Exchange(ref _openAttempted, 1) != 0 ||
            !ContractPatterns.IsSha256(expectedPinSetSha256))
        {
            return null;
        }
        RecoverySnapshot state = receiptAuthority.Verify();
        if (ProductionProofWorkflowDispatch.Select(state).Action !=
                ProductionProofWorkflowAction.RunOneTrial ||
            state.Phase != nameof(ProductionProofWorkflowPhase.Trials) ||
            state.TrialStep != 0 || state.TrialIndex < 0 ||
            state.TrialIndex >= TrialMatrix.All.Count)
        {
            return null;
        }
        TrialDefinition trial = TrialMatrix.All[state.TrialIndex];

        (PinBoundProcessBindingController controller, FixedProcessRunner runner) =
            ProductionProcessBindings.CreateBootstrap();
        PinBoundProcessSession? session = await PinBoundProcessSessionFactory.CreateAsync(
            expectedPinSetSha256,
            controller,
            runner,
            cancellationToken).ConfigureAwait(false);
        if (session is null)
        {
            return null;
        }

        byte[]? first = null;
        byte[]? second = null;
        byte[]? digestKey = null;
        try
        {
            if (!string.Equals(
                    session.ApprovedPinSetSha256,
                    expectedPinSetSha256,
                    StringComparison.Ordinal))
            {
                session.Dispose();
                return null;
            }
            (first, second) = session.TransferPinSamples();
            digestKey = receiptAuthority.ReadDigestKey();
            var result = new ProductionTrialSession(
                session,
                receiptAuthority,
                trial,
                digestKey);
            digestKey = null;
            return result;
        }
        catch
        {
            session.Dispose();
            throw;
        }
        finally
        {
            Zero(first);
            Zero(second);
            Zero(digestKey);
        }
    }

    private static void Zero(byte[]? value)
    {
        if (value is not null)
        {
            CryptographicOperations.ZeroMemory(value);
        }
    }
}

internal sealed class ProductionTrialSession : ITrialSession
{
    private readonly object _gate = new();
    private PinBoundProcessSession? _session;
    private ReceiptOperatorFacade? _receiptAuthority;
    private readonly TrialDefinition _trial;
    private byte[]? _digestKey;
    private CancellationTokenSource? _observerCancellation;
    private Task<ProcessExecutionResult>? _observerTask;
    private JsonElement? _ready;
    private string? _observerRunSetId;
    private int _observerStarted;
    private int _verifyAttempted;
    private int _observerCompleted;
    private bool _disposed;

    internal ProductionTrialSession(
        PinBoundProcessSession session,
        ReceiptOperatorFacade receiptAuthority,
        TrialDefinition trial,
        byte[] digestKey)
    {
        _session = session ?? throw new ArgumentNullException(nameof(session));
        _receiptAuthority = receiptAuthority ??
            throw new ArgumentNullException(nameof(receiptAuthority));
        if (trial.Order < 1 || trial.Order > TrialMatrix.All.Count ||
            !ReferenceEquals(TrialMatrix.All[trial.Order - 1], trial) ||
            digestKey.Length != 32)
        {
            CryptographicOperations.ZeroMemory(digestKey);
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        _trial = trial;
        _digestKey = digestKey;
    }

    public async ValueTask<TrialObserverReadyEvidenceV2> StartObserverAsync(
        CancellationToken cancellationToken)
    {
        RequireOneUse(ref _observerStarted);
        PinBoundProcessSession session = RequireSession();
        (FixedProcessRequest request, string runSetId) =
            FixedProcessCatalog.CreateTrialObserver(_trial);
        CancellationTokenSource linked =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var readySource = new TaskCompletionSource<JsonElement>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_gate)
        {
            ThrowIfDisposed();
            _observerCancellation = linked;
            _observerRunSetId = runSetId;
            _observerTask = session.RunWithReadySignalAsync(
                request,
                line =>
                {
                    try
                    {
                        readySource.TrySetResult(ParseJsonLine(line.Span));
                    }
                    catch (Exception exception)
                    {
                        readySource.TrySetException(exception);
                        throw;
                    }
                },
                linked.Token).AsTask();
        }

        Task first = await Task.WhenAny(readySource.Task, _observerTask)
            .ConfigureAwait(false);
        if (first != readySource.Task)
        {
            using ProcessExecutionResult early = await _observerTask.ConfigureAwait(false);
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        JsonElement ready = await readySource.Task.ConfigureAwait(false);
        lock (_gate)
        {
            _ready = ready.Clone();
        }
        return new TrialObserverReadyEvidenceV2(runSetId, ready);
    }

    public async ValueTask<TrialVerifyEvidenceV2> RunVerifyOnceAsync(
        CancellationToken cancellationToken)
    {
        RequireOneUse(ref _verifyAttempted);
        EndpointSelectorAsset selector = RequireAuthority().ReadEndpointSelector();
        FixedProcessRequest request = FixedProcessCatalog.CreateTrialVerify(
            _trial,
            selector,
            RequireDigestKey());
        using ProcessExecutionResult result = await RequireSession().RunAsync(
            request,
            cancellationToken).ConfigureAwait(false);
        RequireCompleted(result);
        JsonElement publicResult = ParseSingleJsonLine(result.Stdout);
        ZeroDigestKey();
        return new TrialVerifyEvidenceV2(publicResult, result.ExitCode!.Value);
    }

    public async ValueTask<TrialObserverCompleteEvidenceV2> CompleteObserverAsync(
        CancellationToken cancellationToken)
    {
        _ = cancellationToken;
        RequireOneUse(ref _observerCompleted);
        Task<ProcessExecutionResult> task;
        JsonElement ready;
        string runSetId;
        lock (_gate)
        {
            task = _observerTask ??
                throw new OperatorException(OperatorReason.StateUnavailable);
            ready = _ready?.Clone() ??
                throw new OperatorException(OperatorReason.StateUnavailable);
            runSetId = _observerRunSetId ??
                throw new OperatorException(OperatorReason.StateUnavailable);
        }
        using ProcessExecutionResult result = await task.ConfigureAwait(false);
        RequireCompleted(result);
        (JsonElement observedReady, JsonElement final) = ParseTwoJsonLines(result.Stdout);
        if (!CanonicalEqual(ready, observedReady))
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        return new TrialObserverCompleteEvidenceV2(
            runSetId,
            ready,
            final,
            result.ExitCode!.Value);
    }

    public async ValueTask<bool> AbortAndDrainAsync()
    {
        Task<ProcessExecutionResult>? task;
        CancellationTokenSource? cancellation;
        lock (_gate)
        {
            task = _observerTask;
            cancellation = _observerCancellation;
        }
        try
        {
            cancellation?.Cancel();
        }
        catch
        {
        }
        if (task is null)
        {
            return true;
        }
        try
        {
            using ProcessExecutionResult result = await task.ConfigureAwait(false);
            return !result.ProcessMayBeAlive && !result.ExitDrainUncertain;
        }
        catch
        {
            return false;
        }
    }

    public async ValueTask DisposeAsync()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
        }
        _ = await AbortAndDrainAsync().ConfigureAwait(false);
        PinBoundProcessSession? session;
        CancellationTokenSource? cancellation;
        lock (_gate)
        {
            session = _session;
            cancellation = _observerCancellation;
            _session = null;
            _receiptAuthority = null;
            _observerCancellation = null;
        }
        ZeroDigestKey();
        cancellation?.Dispose();
        session?.Dispose();
    }

    private PinBoundProcessSession RequireSession()
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            return _session ?? throw new OperatorException(OperatorReason.StateUnavailable);
        }
    }

    private ReceiptOperatorFacade RequireAuthority()
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            return _receiptAuthority ??
                throw new OperatorException(OperatorReason.StateUnavailable);
        }
    }

    private byte[] RequireDigestKey()
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            return _digestKey ??
                throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
    }

    private void ZeroDigestKey()
    {
        byte[]? key;
        lock (_gate)
        {
            key = _digestKey;
            _digestKey = null;
        }
        if (key is not null)
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private void ThrowIfDisposed()
    {
        if (_disposed)
        {
            throw new ObjectDisposedException(nameof(ProductionTrialSession));
        }
    }

    private static void RequireOneUse(ref int gate)
    {
        if (Interlocked.Exchange(ref gate, 1) != 0)
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
    }

    private static void RequireCompleted(ProcessExecutionResult result)
    {
        if (result.Status != ProcessExecutionStatus.Completed ||
            result.ExitCode is null or < 0 or > 255 ||
            !result.ProcessMayHaveRun || result.ProcessMayBeAlive ||
            result.ExitDrainUncertain)
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
    }

    private static JsonElement ParseJsonLine(ReadOnlySpan<byte> line)
    {
        int length = line.Length;
        while (length > 0 && line[length - 1] is (byte)'\r' or (byte)'\n')
        {
            length--;
        }
        if (length == 0)
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        byte[] copy = line[..length].ToArray();
        try
        {
            using JsonDocument document = JsonDocument.Parse(copy, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 24,
            });
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new OperatorException(OperatorReason.EvidenceGateFailed);
            }
            return document.RootElement.Clone();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    private static JsonElement ParseSingleJsonLine(byte[] stdout)
    {
        int first = Array.IndexOf(stdout, (byte)'\n');
        int length = first >= 0 ? first + 1 : stdout.Length;
        if (length == 0 || stdout.AsSpan(length).ContainsAnyExcept((byte)'\r', (byte)'\n'))
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        return ParseJsonLine(stdout.AsSpan(0, length));
    }

    private static (JsonElement First, JsonElement Second) ParseTwoJsonLines(byte[] stdout)
    {
        int firstEnd = Array.IndexOf(stdout, (byte)'\n');
        if (firstEnd < 0)
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        int secondStart = firstEnd + 1;
        int secondEnd = Array.IndexOf(stdout, (byte)'\n', secondStart);
        int secondLength = secondEnd >= 0 ? secondEnd - secondStart + 1 :
            stdout.Length - secondStart;
        int tail = secondStart + secondLength;
        if (secondLength <= 0 ||
            stdout.AsSpan(tail).ContainsAnyExcept((byte)'\r', (byte)'\n'))
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        return (
            ParseJsonLine(stdout.AsSpan(0, firstEnd + 1)),
            ParseJsonLine(stdout.AsSpan(secondStart, secondLength)));
    }

    private static bool CanonicalEqual(JsonElement first, JsonElement second)
    {
        byte[] left = StrictJson.Canonicalize(first);
        byte[] right = StrictJson.Canonicalize(second);
        try
        {
            return left.AsSpan().SequenceEqual(right);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(left);
            CryptographicOperations.ZeroMemory(right);
        }
    }
}
