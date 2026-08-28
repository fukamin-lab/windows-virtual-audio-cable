using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal enum InstallMutationReadbackState
{
    Exact,
    Absent,
    Partial,
    Unknown,
}

internal sealed record RootDeviceInstallObservation(
    InstallMutationReadbackState State,
    string DeviceInstanceId,
    string EvidenceSha256);

internal sealed record PackageCustodyFingerprint(
    string InfSha256,
    string SysSha256,
    string CatSha256);

internal sealed record RootDriverPackageBinding(
    string DeviceInstanceId,
    string PublishedInf,
    string ProviderName);

internal sealed class DriverPackageInstallObservation : IDisposable
{
    internal DriverPackageInstallObservation(
    InstallMutationReadbackState State,
    InstalledDriverPackageReadbackV2? Readback,
        string evidenceSha256,
        ProtectedSignedPackageLease packageLease)
    {
        this.State = State;
        this.Readback = Readback;
        EvidenceSha256 = evidenceSha256;
        PackageLease = packageLease;
    }

    internal InstallMutationReadbackState State { get; }

    internal InstalledDriverPackageReadbackV2? Readback { get; }

    internal string EvidenceSha256 { get; }

    internal ProtectedSignedPackageLease PackageLease { get; }

    public void Dispose() => PackageLease.Dispose();
}

internal interface IInstallWindowSession : IAsyncDisposable
{
    ValueTask<InstallWindowStartEvidenceV2> StartAsync(CancellationToken cancellationToken);

    ValueTask<RootDeviceInstallObservation> CreateRootDeviceOnceAsync(
        CancellationToken cancellationToken);

    ValueTask<bool> PreflightPackageCustodyOnceAsync(
        CancellationToken cancellationToken);

    ValueTask<DriverPackageInstallObservation> InstallDriverPackageOnceAsync(
        CancellationToken cancellationToken);

    ValueTask<PostInstallProbeEvidenceV2> RunPostInstallProbeOnceAsync(
        CancellationToken cancellationToken);

    ValueTask<(JsonElement Result, int ExitCode)> RunDiagnosticProbeOnceAsync(
        CancellationToken cancellationToken);

    ValueTask<(JsonElement Ready, JsonElement Final, int ExitCode)>
        CompleteObserverAsync(CancellationToken cancellationToken);

    ValueTask<JsonElement> RunAnalyzerSelftestOnceAsync(
        CancellationToken cancellationToken);

    ValueTask<bool> AbortAndDrainAsync();
}

internal interface IInstallWindowSessionFactory
{
    ValueTask<IInstallWindowSession?> OpenAsync(
        ReceiptOperatorFacade receiptAuthority,
        string expectedPinSetSha256,
        CancellationToken cancellationToken);
}

internal sealed class ProductionInstallWindowSessionFactory :
    IInstallWindowSessionFactory
{
    private int _openAttempted;

    public async ValueTask<IInstallWindowSession?> OpenAsync(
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
            var result = new ProductionInstallWindowSession(
                session,
                receiptAuthority,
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

internal sealed class ProductionInstallWindowSession : IInstallWindowSession
{
    private const string HardwareId = "Root\\FukaminVirtualAudioCable";
    private readonly object _gate = new();
    private PinBoundProcessSession? _session;
    private ReceiptOperatorFacade? _receiptAuthority;
    private byte[]? _digestKey;
    private CancellationTokenSource? _observerCancellation;
    private Task<ProcessExecutionResult>? _observerTask;
    private JsonElement? _ready;
    private string? _observerRunSetId;
    private int _started;
    private int _rootAttempted;
    private int _packagePreflightAttempted;
    private int _packageAttempted;
    private int _postProbeCount;
    private int _diagnosticCount;
    private int _observerCompleted;
    private int _selftestAttempted;
    private bool _disposed;
    private PackageCustodyFingerprint? _packageCustodyFingerprint;

    internal ProductionInstallWindowSession(
        PinBoundProcessSession session,
        ReceiptOperatorFacade receiptAuthority,
        byte[] digestKey)
    {
        _session = session ?? throw new ArgumentNullException(nameof(session));
        _receiptAuthority = receiptAuthority ??
            throw new ArgumentNullException(nameof(receiptAuthority));
        if (digestKey.Length != 32)
        {
            CryptographicOperations.ZeroMemory(digestKey);
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        _digestKey = digestKey;
    }

    public async ValueTask<InstallWindowStartEvidenceV2> StartAsync(
        CancellationToken cancellationToken)
    {
        RequireOneUse(ref _started);
        PinBoundProcessSession session = RequireSession();
        (FixedProcessRequest request, string runSetId) =
            FixedProcessCatalog.CreateInstallObserver();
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

        (JsonElement firstSnapshot, int firstExit) = await RunSingleJsonAsync(
            FixedProcessCatalog.Create(
                FixedProcessOperation.LiveAudioSnapshotDigest,
                RequireDigestKey()),
            cancellationToken).ConfigureAwait(false);
        (JsonElement secondSnapshot, int secondExit) = await RunSingleJsonAsync(
            FixedProcessCatalog.Create(
                FixedProcessOperation.LiveAudioSnapshotDigest,
                RequireDigestKey()),
            cancellationToken).ConfigureAwait(false);
        return new InstallWindowStartEvidenceV2(
            runSetId,
            ready,
            firstSnapshot,
            firstExit,
            secondSnapshot,
            secondExit);
    }

    public async ValueTask<RootDeviceInstallObservation> CreateRootDeviceOnceAsync(
        CancellationToken cancellationToken)
    {
        RequireOneUse(ref _rootAttempted);
        string runId = RequireAuthority().Verify().RunId;
        string deviceInstanceId = ExpectedDeviceInstanceId(runId);
        using ProcessExecutionResult process = await RequireSession().RunAsync(
            FixedProcessCatalog.CreateAddRootDevice(runId),
            cancellationToken).ConfigureAwait(false);
        RootDeviceNativeReadback readback;
        try
        {
            readback = new WindowsRootDeviceNativeApi().ReadExact(
                deviceInstanceId,
                HardwareId);
        }
        catch
        {
            readback = new RootDeviceNativeReadback(
                RootDeviceReadbackState.Unknown,
                Win32ErrorCode: null);
        }
        bool processSucceeded = ProcessCompletedCleanly(process);
        InstallMutationReadbackState state = readback.State switch
        {
            RootDeviceReadbackState.Exact when processSucceeded =>
                InstallMutationReadbackState.Exact,
            RootDeviceReadbackState.Exact => InstallMutationReadbackState.Unknown,
            RootDeviceReadbackState.Absent => InstallMutationReadbackState.Absent,
            RootDeviceReadbackState.SelectorMismatch => InstallMutationReadbackState.Partial,
            _ => InstallMutationReadbackState.Unknown,
        };
        return new RootDeviceInstallObservation(
            state,
            deviceInstanceId,
            EvidenceSha256(
                "root-device",
                process,
                state.ToString(),
                readback.Win32ErrorCode?.ToString() ?? "none"));
    }

    public async ValueTask<DriverPackageInstallObservation>
        InstallDriverPackageOnceAsync(CancellationToken cancellationToken)
    {
        RequireOneUse(ref _packageAttempted);
        PackageCustodyFingerprint preflight = _packageCustodyFingerprint ??
            throw new OperatorException(OperatorReason.StateUnavailable);
        ProtectedSignedPackageLease packageLease = RequireAuthority().AcquireSignedPackage();
        ProcessExecutionResult? process = null;
        try
        {
            if (!PackageCustodyMatches(packageLease, preflight))
            {
                throw new OperatorException(OperatorReason.EvidenceGateFailed);
            }
            process = await RequireSession().RunAsync(
                FixedProcessCatalog.CreateAddDriverPackage(packageLease),
                cancellationToken).ConfigureAwait(false);
            string? publishedInf = WindowsInstalledDriverPackageForwardReader
                .TryReadPublishedInf(packageLease.InfPath);
            string expectedDeviceInstanceId = ExpectedDeviceInstanceId(
                RequireAuthority().Verify().RunId);
            RootDriverPackageBinding? firstBinding = publishedInf is null
                ? null
                : WindowsInstalledDriverPackageForwardReader
                    .TryReadExactRootBinding(expectedDeviceInstanceId, publishedInf);
            RootDriverPackageBinding? secondBinding = publishedInf is null
                ? null
                : WindowsInstalledDriverPackageForwardReader
                    .TryReadExactRootBinding(expectedDeviceInstanceId, publishedInf);
            RootDriverPackageBinding? binding = firstBinding is not null &&
                firstBinding == secondBinding
                    ? firstBinding
                    : null;
            string? installedInfSha256 = binding is null
                ? null
                : WindowsInstalledDriverPackageForwardReader
                    .TryReadInstalledInfSha256(binding.PublishedInf);
            if (binding is null || installedInfSha256 is null)
            {
                return new DriverPackageInstallObservation(
                    process.Status == ProcessExecutionStatus.Completed &&
                        process.ExitCode != 0
                        ? InstallMutationReadbackState.Absent
                        : InstallMutationReadbackState.Unknown,
                    Readback: null,
                    EvidenceSha256("driver-package", process,
                        "root-binding-unavailable"),
                    packageLease);
            }

            InstallMutationReadbackState state = ProcessCompletedCleanly(process) &&
                string.Equals(
                    installedInfSha256,
                    packageLease.InfSha256,
                    StringComparison.Ordinal)
                    ? InstallMutationReadbackState.Exact
                    : InstallMutationReadbackState.Partial;
            var readback = new InstalledDriverPackageReadbackV2(
                binding.DeviceInstanceId,
                binding.PublishedInf,
                binding.ProviderName,
                "VirtualAudioCable.inf",
                installedInfSha256);
            return new DriverPackageInstallObservation(
                state,
                readback,
                EvidenceSha256(
                    "driver-package",
                    process,
                    state.ToString(),
                    binding.PublishedInf),
                packageLease);
        }
        catch
        {
            packageLease.Dispose();
            throw;
        }
        finally
        {
            process?.Dispose();
        }
    }

    public ValueTask<bool> PreflightPackageCustodyOnceAsync(
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        RequireOneUse(ref _packagePreflightAttempted);
        using ProtectedSignedPackageLease packageLease =
            RequireAuthority().AcquireSignedPackage();
        _packageCustodyFingerprint = new PackageCustodyFingerprint(
            packageLease.InfSha256,
            packageLease.SysSha256,
            packageLease.CatSha256);
        return ValueTask.FromResult(true);
    }

    public async ValueTask<PostInstallProbeEvidenceV2> RunPostInstallProbeOnceAsync(
        CancellationToken cancellationToken)
    {
        int sample = Interlocked.Increment(ref _postProbeCount);
        if (sample is < 1 or > 2)
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
        byte[] key = RequireDigestKey();
        EndpointSelectorAsset selector = RequireAuthority().ReadEndpointSelector();
        (JsonElement snapshot, int snapshotExit) = await RunSingleJsonAsync(
            FixedProcessCatalog.Create(
                FixedProcessOperation.LiveAudioSnapshotDigest,
                key),
            cancellationToken).ConfigureAwait(false);
        (JsonElement attestation, int attestationExit) = await RunSingleJsonAsync(
            FixedProcessCatalog.CreateLiveAudioAttestedProbe(selector, key),
            cancellationToken).ConfigureAwait(false);
        if (sample == 2)
        {
            ZeroDigestKey();
        }
        return new PostInstallProbeEvidenceV2(
            snapshot,
            snapshotExit,
            attestation,
            attestationExit);
    }

    public async ValueTask<(JsonElement Result, int ExitCode)>
        RunDiagnosticProbeOnceAsync(CancellationToken cancellationToken)
    {
        int sample = Interlocked.Increment(ref _diagnosticCount);
        if (sample is < 1 or > 2)
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
        return await RunSingleJsonAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.LiveAudioProbe),
            cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<(JsonElement Ready, JsonElement Final, int ExitCode)>
        CompleteObserverAsync(CancellationToken cancellationToken)
    {
        _ = cancellationToken;
        RequireOneUse(ref _observerCompleted);
        Task<ProcessExecutionResult> task;
        JsonElement ready;
        lock (_gate)
        {
            task = _observerTask ??
                throw new OperatorException(OperatorReason.StateUnavailable);
            ready = _ready?.Clone() ??
                throw new OperatorException(OperatorReason.StateUnavailable);
        }
        using ProcessExecutionResult result = await task.ConfigureAwait(false);
        RequireCompleted(result);
        (JsonElement observedReady, JsonElement final) = ParseTwoJsonLines(result.Stdout);
        if (!CanonicalEqual(ready, observedReady))
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        return (ready, final, result.ExitCode!.Value);
    }

    public async ValueTask<JsonElement> RunAnalyzerSelftestOnceAsync(
        CancellationToken cancellationToken)
    {
        RequireOneUse(ref _selftestAttempted);
        (JsonElement result, int exitCode) = await RunSingleJsonAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.LiveAudioSelftest),
            cancellationToken).ConfigureAwait(false);
        if (exitCode != 0)
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["processExitCode"] = exitCode,
            ["publicResult"] = result,
        });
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

    private async ValueTask<(JsonElement Result, int ExitCode)> RunSingleJsonAsync(
        FixedProcessRequest request,
        CancellationToken cancellationToken)
    {
        using ProcessExecutionResult result = await RequireSession().RunAsync(
            request,
            cancellationToken).ConfigureAwait(false);
        RequireCompleted(result);
        return (ParseSingleJsonLine(result.Stdout), result.ExitCode!.Value);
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

    private static bool ProcessCompletedCleanly(ProcessExecutionResult result) =>
        result.Status == ProcessExecutionStatus.Completed &&
        result.ExitCode == 0 &&
        result.ProcessMayHaveRun &&
        !result.ProcessMayBeAlive &&
        !result.ExitDrainUncertain;

    internal static bool AcceptsMutationProcessResultForSelfTest(
        ProcessExecutionResult result) => ProcessCompletedCleanly(result);

    private static bool PackageCustodyMatches(
        ProtectedSignedPackageLease packageLease,
        PackageCustodyFingerprint fingerprint) =>
        string.Equals(packageLease.InfSha256, fingerprint.InfSha256,
            StringComparison.Ordinal) &&
        string.Equals(packageLease.SysSha256, fingerprint.SysSha256,
            StringComparison.Ordinal) &&
        string.Equals(packageLease.CatSha256, fingerprint.CatSha256,
            StringComparison.Ordinal);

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
            throw new ObjectDisposedException(nameof(ProductionInstallWindowSession));
        }
    }

    private static void RequireOneUse(ref int gate)
    {
        if (Interlocked.Exchange(ref gate, 1) != 0)
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
    }

    private static string ExpectedDeviceInstanceId(string runId) =>
        "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
        Guid.ParseExact(runId, "D").ToString("N").ToUpperInvariant();

    private static string EvidenceSha256(
        string domain,
        ProcessExecutionResult result,
        params string[] facts)
    {
        string value = string.Join(
            '\0',
            new[]
            {
                "WVAC_PRODUCTION_INSTALL_WINDOW_PROCESS_V1",
                domain,
                result.Status.ToString(),
                result.ExitCode?.ToString() ?? "none",
                result.StdoutSha256,
                result.StderrSha256,
                result.ProcessMayHaveRun.ToString(),
                result.ProcessMayBeAlive.ToString(),
                result.ExitDrainUncertain.ToString(),
            }.Concat(facts));
        return StrictJson.Sha256Hex(Encoding.UTF8.GetBytes(value));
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

internal static class WindowsInstalledDriverPackageForwardReader
{
    private const int MaximumPublishedInfChars = 64;
    private const uint CrSuccess = 0;
    private const uint CrBufferSmall = 0x0000001a;
    private const uint DevPropTypeString = 0x00000012;
    private const uint DevPropTypeStringList = 0x00002012;
    private const uint DnStarted = 0x00000008;
    private const int MaximumPropertyBytes = 64 * 1024;
    private const string HardwareId = "Root\\FukaminVirtualAudioCable";
    private const string ServiceName = "wvac";
    private const string ProviderName = "Fukamin Lab";

    private static readonly DevPropKey DeviceHardwareIds =
        new(new Guid("A45C254E-DF1C-4EFD-8020-67D146A850E0"), 3);
    private static readonly DevPropKey DeviceService =
        new(new Guid("A45C254E-DF1C-4EFD-8020-67D146A850E0"), 6);
    private static readonly DevPropKey DeviceDriverInfPath =
        new(new Guid("A8B865DD-2E3D-4094-AD97-E593A70C75D6"), 5);
    private static readonly DevPropKey DeviceMatchingDeviceId =
        new(new Guid("A8B865DD-2E3D-4094-AD97-E593A70C75D6"), 8);
    private static readonly DevPropKey DeviceDriverProvider =
        new(new Guid("A8B865DD-2E3D-4094-AD97-E593A70C75D6"), 9);

    internal static string? TryReadPublishedInf(string packageInfPath)
    {
        if (!OperatingSystem.IsWindows() ||
            string.IsNullOrWhiteSpace(packageInfPath) ||
            !Path.IsPathFullyQualified(packageInfPath))
        {
            return null;
        }
        try
        {
            char[] buffer = new char[MaximumPublishedInfChars];
            if (!SetupGetInfPublishedNameW(
                    packageInfPath,
                    buffer,
                    checked((uint)buffer.Length),
                    out uint required) ||
                required is 0 or > MaximumPublishedInfChars)
            {
                return null;
            }
            int terminator = Array.IndexOf(buffer, '\0');
            if (terminator <= 0)
            {
                return null;
            }
            string value = new(buffer, 0, terminator);
            return ContractPatterns.IsPublishedInf(value) ? value.ToLowerInvariant() : null;
        }
        catch
        {
            return null;
        }
    }

    internal static string? TryReadInstalledInfSha256(string publishedInf)
    {
        if (!OperatingSystem.IsWindows() ||
            !ContractPatterns.IsPublishedInf(publishedInf))
        {
            return null;
        }
        try
        {
            string systemDirectory = Path.GetFullPath(Environment.SystemDirectory);
            string systemRoot = Path.GetFullPath(
                Directory.GetParent(systemDirectory)?.FullName ?? string.Empty);
            string infRoot = Path.GetFullPath(Path.Combine(systemRoot, "INF"));
            string path = Path.GetFullPath(Path.Combine(infRoot, publishedInf));
            if (!string.Equals(
                    Path.GetDirectoryName(path),
                    infRoot,
                    StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }
            using IFixedFileIdentityLease lease =
                new WindowsFixedFileIdentityReader().OpenVerified(
                    new FixedBindingPath(
                        "driver-package-forward/installed-inf",
                        path,
                        FixedBindingPathKind.File));
            return lease.ConfirmCurrent() ? lease.Identity.Sha256 : null;
        }
        catch
        {
            return null;
        }
    }

    internal static RootDriverPackageBinding? TryReadExactRootBinding(
        string expectedDeviceInstanceId,
        string expectedPublishedInf)
    {
        if (!OperatingSystem.IsWindows() ||
            !ContractPatterns.IsPublishedInf(expectedPublishedInf) ||
            !string.Equals(
                expectedPublishedInf,
                expectedPublishedInf.ToLowerInvariant(),
                StringComparison.Ordinal))
        {
            return null;
        }
        try
        {
            if (CM_Locate_DevNodeW(
                    out uint devInst,
                    expectedDeviceInstanceId,
                    flags: 0) != CrSuccess ||
                CM_Get_Device_ID_Size(out uint idLength, devInst, flags: 0) !=
                    CrSuccess ||
                idLength == 0 || idLength >= MaximumPropertyBytes / sizeof(char))
            {
                return null;
            }
            var actualDeviceInstanceId = new StringBuilder(checked((int)idLength + 1));
            if (CM_Get_Device_IDW(
                    devInst,
                    actualDeviceInstanceId,
                    idLength + 1,
                    flags: 0) != CrSuccess ||
                CM_Get_DevNode_Status(
                    out uint status,
                    out uint problemNumber,
                    devInst,
                    flags: 0) != CrSuccess ||
                !TryReadStringList(devInst, DeviceHardwareIds, out string[] hardwareIds) ||
                !TryReadString(devInst, DeviceMatchingDeviceId, out string matchingId) ||
                !TryReadString(devInst, DeviceService, out string serviceName) ||
                !TryReadString(devInst, DeviceDriverProvider, out string providerName) ||
                !TryReadString(devInst, DeviceDriverInfPath, out string publishedInf) ||
                !RootBindingMatchesForSelfTest(
                    expectedDeviceInstanceId,
                    expectedPublishedInf,
                    actualDeviceInstanceId.ToString(),
                    hardwareIds,
                    matchingId,
                    serviceName,
                    providerName,
                    publishedInf,
                    started: (status & DnStarted) != 0,
                    problemNumber: problemNumber))
            {
                return null;
            }
            return new RootDriverPackageBinding(
                actualDeviceInstanceId.ToString(),
                publishedInf.ToLowerInvariant(),
                providerName);
        }
        catch
        {
            return null;
        }
    }

    internal static bool RootBindingMatchesForSelfTest(
        string expectedDeviceInstanceId,
        string expectedPublishedInf,
        string actualDeviceInstanceId,
        IReadOnlyList<string> hardwareIds,
        string matchingId,
        string serviceName,
        string providerName,
        string publishedInf,
        bool started,
        uint problemNumber) =>
        ContractPatterns.IsPublishedInf(expectedPublishedInf) &&
        string.Equals(expectedPublishedInf, expectedPublishedInf.ToLowerInvariant(),
            StringComparison.Ordinal) &&
        string.Equals(actualDeviceInstanceId, expectedDeviceInstanceId,
            StringComparison.Ordinal) &&
        hardwareIds.Count == 1 &&
        string.Equals(hardwareIds[0], HardwareId,
            StringComparison.OrdinalIgnoreCase) &&
        string.Equals(matchingId, HardwareId,
            StringComparison.OrdinalIgnoreCase) &&
        string.Equals(serviceName, ServiceName,
            StringComparison.OrdinalIgnoreCase) &&
        string.Equals(providerName, ProviderName, StringComparison.Ordinal) &&
        string.Equals(publishedInf, expectedPublishedInf,
            StringComparison.OrdinalIgnoreCase) &&
        started && problemNumber == 0;

    private static bool TryReadString(
        uint devInst,
        DevPropKey key,
        out string value)
    {
        value = string.Empty;
        if (!TryReadProperty(devInst, key, out uint type, out byte[] bytes))
        {
            return false;
        }
        try
        {
            if (type != DevPropTypeString || bytes.Length < 2 ||
                bytes.Length % 2 != 0)
            {
                return false;
            }
            string decoded = Encoding.Unicode.GetString(bytes);
            if (!decoded.EndsWith('\0') || decoded[..^1].Contains('\0'))
            {
                return false;
            }
            value = decoded[..^1];
            return value.Length != 0;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static bool TryReadStringList(
        uint devInst,
        DevPropKey key,
        out string[] values)
    {
        values = [];
        if (!TryReadProperty(devInst, key, out uint type, out byte[] bytes))
        {
            return false;
        }
        try
        {
            if (type != DevPropTypeStringList || bytes.Length < 4 ||
                bytes.Length % 2 != 0)
            {
                return false;
            }
            string decoded = Encoding.Unicode.GetString(bytes);
            if (!decoded.EndsWith("\0\0", StringComparison.Ordinal))
            {
                return false;
            }
            string[] parsed = decoded[..^2].Split('\0', StringSplitOptions.None);
            if (parsed.Length == 0 || parsed.Any(string.IsNullOrEmpty))
            {
                return false;
            }
            values = parsed;
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static bool TryReadProperty(
        uint devInst,
        DevPropKey key,
        out uint type,
        out byte[] bytes)
    {
        type = 0;
        bytes = [];
        uint size = 0;
        DevPropKey mutableKey = key;
        uint query = CM_Get_DevNode_PropertyW(
            devInst,
            ref mutableKey,
            out type,
            null,
            ref size,
            0);
        if (query != CrBufferSmall || size == 0 || size > MaximumPropertyBytes)
        {
            return false;
        }
        bytes = new byte[size];
        uint returnedSize = size;
        mutableKey = key;
        uint fill = CM_Get_DevNode_PropertyW(
            devInst,
            ref mutableKey,
            out type,
            bytes,
            ref returnedSize,
            0);
        if (fill == CrSuccess && returnedSize == size)
        {
            return true;
        }
        CryptographicOperations.ZeroMemory(bytes);
        bytes = [];
        return false;
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct DevPropKey(Guid formatId, uint propertyId)
    {
        internal readonly Guid FormatId = formatId;
        internal readonly uint PropertyId = propertyId;
    }

    [DllImport("setupapi.dll", EntryPoint = "SetupGetInfPublishedNameW",
        SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupGetInfPublishedNameW(
        string driverPackageInfPath,
        [Out] char[] publishedInfName,
        uint publishedInfNameSize,
        out uint requiredSize);

    [DllImport("CfgMgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CM_Locate_DevNodeW(
        out uint deviceInstance,
        string deviceId,
        uint flags);

    [DllImport("CfgMgr32.dll")]
    private static extern uint CM_Get_Device_ID_Size(
        out uint length,
        uint deviceInstance,
        uint flags);

    [DllImport("CfgMgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CM_Get_Device_IDW(
        uint deviceInstance,
        StringBuilder buffer,
        uint bufferLength,
        uint flags);

    [DllImport("CfgMgr32.dll")]
    private static extern uint CM_Get_DevNode_Status(
        out uint status,
        out uint problemNumber,
        uint deviceInstance,
        uint flags);

    [DllImport("CfgMgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CM_Get_DevNode_PropertyW(
        uint deviceInstance,
        ref DevPropKey propertyKey,
        out uint propertyType,
        [Out] byte[]? propertyBuffer,
        ref uint propertyBufferSize,
        uint flags);
}
