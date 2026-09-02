using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Wvac.ProofOperator;

internal static class NativeProcessSmoke
{
    internal const string PublicCode = "WVAC_PROOF_OPERATOR_NATIVE_PROCESS_SMOKE_V1";
    internal const string PublicCommand = "native-process-smoke";
    internal const string PublicOptIn = "--explicit-opt-in";
    internal const string ChildResultSchema = "WVAC_PROOF_OPERATOR_NATIVE_SMOKE_RESULT_V1";
    internal const string EvidenceDomain = "WVAC_PROOF_OPERATOR_NATIVE_SMOKE_V1";
    private const string InternalChild = "--internal-native-smoke-child";
    private const string InternalDescendant = "--internal-native-smoke-descendant";
    private const string DescendantSchema = "WVAC_PROOF_OPERATOR_NATIVE_SMOKE_DESCENDANT_V1";
    private const string FixedStderr = "wvac-native-smoke-stderr-v1\n";
    private const string NativeSmokeCancellationReadyLine =
        "WVAC_PROOF_OPERATOR_NATIVE_SMOKE_CANCELLATION_READY_V1\n";
    private const string SentinelHandleEnvironment =
        "WVAC_PROOF_OPERATOR_SMOKE_SENTINEL_HANDLE";
    private const string SentinelNameEnvironment =
        "WVAC_PROOF_OPERATOR_SMOKE_SENTINEL_NAME";
    private const string SentinelNamePrefix =
        @"Local\WVAC_PROOF_OPERATOR_SMOKE_SENTINEL_";
    private const int ErrorInvalidHandle = 6;
    private const int ErrorAlreadyExists = 183;
    private const int ErrorNotSameObject = 1656;
    private const uint Synchronize = 0x00100000;

    internal static bool IsOptInCommand(string[] args) =>
        args.AsSpan().SequenceEqual([PublicCommand, PublicOptIn]);

    internal static bool TryHandleInternal(string[] args, out int exitCode)
    {
        if (args.Length > 0 && string.Equals(args[0], InternalChild, StringComparison.Ordinal))
        {
            exitCode = RunChild(args);
            return true;
        }
        if (args.AsSpan().SequenceEqual([InternalDescendant, DescendantSchema]))
        {
            Thread.Sleep(TimeSpan.FromSeconds(5));
            exitCode = 0;
            return true;
        }

        exitCode = 0;
        return false;
    }

    internal static async Task<int> RunOptInAsync(CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows())
        {
            WritePublicResult(ok: false, roundTrip: false, timeout: false, cancellation: false,
                jobTreeEmpty: false, evidenceSha256: StrictJson.Sha256Hex([]));
            return 3;
        }

        bool roundTrip = false;
        bool timeout = false;
        bool cancellation = false;
        bool treeEmpty = false;
        string evidence = StrictJson.Sha256Hex([]);
        try
        {
            using NativeSmokeSentinel sentinel = CreateInheritableSentinel();
            NativeSmokeLocationResolver locations = new(
                sentinel.Handle.DangerousGetHandle(),
                sentinel.Name);
            NativeSmokeBindingVerifier bindings = new(locations.ExecutablePath);
            RecordingJobFactory jobs = new();
            FixedProcessRunner runner = new(
                locations,
                bindings,
                new WindowsFixedChildProcessFactory(),
                jobs,
                new SystemProcessRunnerClock());

            (roundTrip, evidence) = await RunRoundTripAsync(runner, jobs, cancellationToken)
                .ConfigureAwait(false);
            timeout = await RunTerminalAsync(
                runner,
                jobs,
                FixedProcessOperation.NativeSmokeTimeout,
                ProcessExecutionStatus.TimedOut,
                cancel: false,
                cancellationToken).ConfigureAwait(false);
            cancellation = await RunTerminalAsync(
                runner,
                jobs,
                FixedProcessOperation.NativeSmokeCancellation,
                ProcessExecutionStatus.Cancelled,
                cancel: true,
                cancellationToken).ConfigureAwait(false);
            treeEmpty = jobs.AllFinalAccountingZero;
        }
        catch
        {
            roundTrip = false;
            timeout = false;
            cancellation = false;
            treeEmpty = false;
            evidence = StrictJson.Sha256Hex([]);
        }

        bool ok = roundTrip && timeout && cancellation && treeEmpty;
        WritePublicResult(ok, roundTrip, timeout, cancellation, treeEmpty, evidence);
        return ok ? 0 : 4;
    }

    internal static bool IsExactRoundTripArguments(IReadOnlyList<string> args) =>
        args.SequenceEqual(
            [
                InternalChild,
                FixedProcessCatalog.NativeSmokeChildSchema,
                "roundtrip",
                "",
                "space value",
                "quote\"value",
                "trailing\\",
            ],
            StringComparer.Ordinal);

    private static int RunChild(string[] args)
    {
        bool roundTrip = IsExactRoundTripArguments(args);
        bool timeoutTerminal = args.AsSpan().SequenceEqual(
            [InternalChild, FixedProcessCatalog.NativeSmokeChildSchema, "timeout"]);
        bool cancellationTerminal = args.AsSpan().SequenceEqual(
            [InternalChild, FixedProcessCatalog.NativeSmokeChildSchema, "cancellation"]);
        bool terminal = timeoutTerminal || cancellationTerminal;
        if (!roundTrip && !terminal)
        {
            return 2;
        }

        byte[] secret = new byte[32];
        try
        {
            bool legacyAbsent = string.IsNullOrEmpty(Environment.GetEnvironmentVariable(
                WindowsFixedChildProcessFactory.LegacySecretEnvironmentVariable));
            bool secretExact = ReadSecret(secret);
            bool stdinExact = ReadExactStdin();
            bool environmentExact = ValidateAndClearEnvironment();
            bool sentinelExcluded = ValidateAndClearSentinel();
            bool inJob = IsCurrentProcessInJob();
            if (!secretExact || !stdinExact || !legacyAbsent || !environmentExact ||
                !sentinelExcluded || !inJob)
            {
                return 4;
            }

            if (terminal)
            {
                if (cancellationTerminal)
                {
                    byte[] ready = Encoding.UTF8.GetBytes(NativeSmokeCancellationReadyLine);
                    try
                    {
                        Stream stdout = Console.OpenStandardOutput();
                        stdout.Write(ready);
                        stdout.Flush();
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(ready);
                    }
                }
                Thread.Sleep(Timeout.InfiniteTimeSpan);
                return 4;
            }

            bool descendantStarted = StartFixedDescendant();
            if (!descendantStarted)
            {
                return 4;
            }

            byte[] challenge = FixedProcessCatalog.CloneNativeSmokeChallenge();
            string hmac;
            try
            {
                hmac = Convert.ToHexString(HMACSHA256.HashData(secret, challenge)).ToLowerInvariant();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(challenge);
            }

            string evidenceSha256 = DomainDigest(CreateFixedEvidence());
            byte[] output = StrictJson.Canonicalize(StrictJson.ToElement(
                new Dictionary<string, object?>
                {
                    ["schema"] = ChildResultSchema,
                    ["argvExact"] = true,
                    ["environmentExact"] = true,
                    ["inJob"] = true,
                    ["secretExact32AndEof"] = true,
                    ["sentinelExcluded"] = true,
                    ["stdinExact"] = true,
                    ["challengeHmacSha256"] = hmac,
                    ["evidenceSha256"] = evidenceSha256,
                }));
            try
            {
                Console.OpenStandardOutput().Write(output);
                Console.OpenStandardOutput().WriteByte((byte)'\n');
                byte[] stderr = Encoding.UTF8.GetBytes(FixedStderr);
                try
                {
                    Console.OpenStandardError().Write(stderr);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(stderr);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(output);
            }
            return 0;
        }
        catch
        {
            return 4;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    private static async Task<(bool Passed, string EvidenceSha256)> RunRoundTripAsync(
        FixedProcessRunner runner,
        RecordingJobFactory jobs,
        CancellationToken cancellationToken)
    {
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        try
        {
            using ProcessExecutionResult result = await runner.RunAsync(
                FixedProcessCatalog.Create(FixedProcessOperation.NativeSmokeRoundTrip, secret),
                cancellationToken).ConfigureAwait(false);
            if (result.Status != ProcessExecutionStatus.Completed || result.ExitCode != 0 ||
                result.ProcessMayBeAlive || result.ExitDrainUncertain || !result.ProcessMayHaveRun ||
                result.StderrBytes != Encoding.UTF8.GetByteCount(FixedStderr) ||
                !string.Equals(
                    result.StderrSha256,
                    StrictJson.Sha256Hex(Encoding.UTF8.GetBytes(FixedStderr)),
                    StringComparison.Ordinal) ||
                !jobs.SawDescendant)
            {
                return (false, StrictJson.Sha256Hex([]));
            }

            if (!TryVerifyRoundTripChildResult(result.Stdout, secret, out string evidence))
            {
                return (false, StrictJson.Sha256Hex([]));
            }
            return (true, evidence);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    internal static bool TryVerifyRoundTripChildResult(
        byte[] stdout,
        ReadOnlySpan<byte> secret,
        out string evidenceSha256)
    {
        evidenceSha256 = StrictJson.Sha256Hex([]);
        if (secret.Length != 32)
        {
            return false;
        }
        try
        {
            using JsonDocument document = StrictJson.Parse(stdout);
            Dictionary<string, JsonElement> root = StrictJson.RequireObject(
                document.RootElement,
                "schema", "argvExact", "environmentExact", "inJob",
                "secretExact32AndEof", "sentinelExcluded", "stdinExact",
                "challengeHmacSha256", "evidenceSha256");
            StrictJson.RequireLiteral(root["schema"], ChildResultSchema);
            if (!StrictJson.RequireBoolean(root["argvExact"]) ||
                !StrictJson.RequireBoolean(root["environmentExact"]) ||
                !StrictJson.RequireBoolean(root["inJob"]) ||
                !StrictJson.RequireBoolean(root["secretExact32AndEof"]) ||
                !StrictJson.RequireBoolean(root["sentinelExcluded"]) ||
                !StrictJson.RequireBoolean(root["stdinExact"]))
            {
                return false;
            }

            byte[] challenge = FixedProcessCatalog.CloneNativeSmokeChallenge();
            string expectedHmac;
            try
            {
                expectedHmac = Convert.ToHexString(HMACSHA256.HashData(secret, challenge))
                    .ToLowerInvariant();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(challenge);
            }

            string expectedEvidence = DomainDigest(CreateFixedEvidence());
            string suppliedEvidence = StrictJson.RequireSha256(root["evidenceSha256"]);
            if (!string.Equals(
                    StrictJson.RequireSha256(root["challengeHmacSha256"]),
                    expectedHmac,
                    StringComparison.Ordinal) ||
                !string.Equals(suppliedEvidence, expectedEvidence, StringComparison.Ordinal))
            {
                return false;
            }
            evidenceSha256 = expectedEvidence;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static async Task<bool> RunTerminalAsync(
        FixedProcessRunner runner,
        RecordingJobFactory jobs,
        FixedProcessOperation operation,
        ProcessExecutionStatus expectedStatus,
        bool cancel,
        CancellationToken outerCancellation)
    {
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        using CancellationTokenSource local = CancellationTokenSource.CreateLinkedTokenSource(
            outerCancellation);
        int readySignalCount = 0;
        void CancelOnReady(ReadOnlyMemory<byte> firstLine)
        {
            byte[] expected = Encoding.UTF8.GetBytes(NativeSmokeCancellationReadyLine);
            try
            {
                if (!firstLine.Span.SequenceEqual(expected) ||
                    Interlocked.CompareExchange(ref readySignalCount, 1, 0) != 0)
                {
                    return;
                }
                try
                {
                    local.Cancel();
                }
                catch
                {
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(expected);
            }
        }
        try
        {
            using ProcessExecutionResult result = cancel
                ? await runner.RunNativeSmokeCancellationWithReadySignalAsync(
                    FixedProcessCatalog.Create(operation, secret),
                    CancelOnReady,
                    local.Token).ConfigureAwait(false)
                : await runner.RunAsync(
                    FixedProcessCatalog.Create(operation, secret),
                    local.Token).ConfigureAwait(false);
            return result.Status == expectedStatus && !result.ProcessMayBeAlive &&
                !result.ExitDrainUncertain && result.ProcessMayHaveRun && jobs.LastFinalAccountingZero &&
                (!cancel || readySignalCount == 1 &&
                    jobs.LastTerminationObservedActiveProcesses);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    private static bool ReadSecret(byte[] destination)
    {
        string? rawHandle = Environment.GetEnvironmentVariable(
            WindowsFixedChildProcessFactory.SecretPipeHandleEnvironmentVariable);
        Environment.SetEnvironmentVariable(
            WindowsFixedChildProcessFactory.SecretPipeHandleEnvironmentVariable,
            null);
        if (string.IsNullOrEmpty(rawHandle) || rawHandle[0] == '0' ||
            !long.TryParse(rawHandle, NumberStyles.None, CultureInfo.InvariantCulture, out long value) ||
            value <= 0 || value != new IntPtr(value).ToInt64())
        {
            return false;
        }

        using SafePipeHandle handle = new(new IntPtr(value), ownsHandle: true);
        using AnonymousPipeClientStream pipe = new(PipeDirection.In, handle);
        int offset = 0;
        while (offset < destination.Length)
        {
            int read = pipe.Read(destination, offset, destination.Length - offset);
            if (read == 0)
            {
                return false;
            }
            offset += read;
        }
        return pipe.ReadByte() == -1;
    }

    private static bool ReadExactStdin()
    {
        byte[] expected = FixedProcessCatalog.CloneNativeSmokeChallenge();
        byte[] actual = new byte[expected.Length + 1];
        try
        {
            Stream input = Console.OpenStandardInput();
            int offset = 0;
            while (offset < actual.Length)
            {
                int read = input.Read(actual, offset, actual.Length - offset);
                if (read == 0)
                {
                    break;
                }
                offset += read;
            }
            return offset == expected.Length && actual.AsSpan(0, offset).SequenceEqual(expected);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expected);
            CryptographicOperations.ZeroMemory(actual);
        }
    }

    private static bool ValidateAndClearEnvironment()
    {
        string[] allowed =
        [
            "DOTNET_ROOT_X64",
            SentinelHandleEnvironment,
            SentinelNameEnvironment,
        ];
        string[] names = Environment.GetEnvironmentVariables().Keys.Cast<string>().ToArray();
        return allowed.All(required => names.Contains(required, StringComparer.OrdinalIgnoreCase)) &&
            names.All(name => allowed.Contains(name, StringComparer.OrdinalIgnoreCase));
    }

    private static bool ValidateAndClearSentinel()
    {
        string? rawHandle = Environment.GetEnvironmentVariable(SentinelHandleEnvironment);
        string? name = Environment.GetEnvironmentVariable(SentinelNameEnvironment);
        Environment.SetEnvironmentVariable(SentinelHandleEnvironment, null);
        Environment.SetEnvironmentVariable(SentinelNameEnvironment, null);
        if (rawHandle is null || !IsSentinelName(name) ||
            !long.TryParse(
                rawHandle,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out long value) ||
            value <= 0 || value != new IntPtr(value).ToInt64())
        {
            return false;
        }

        IntPtr candidate = new(value);
        bool candidateWasValid = NativeMethods.GetHandleInformation(candidate, out _);
        int candidateError = Marshal.GetLastPInvokeError();
        if (!candidateWasValid && candidateError != ErrorInvalidHandle)
        {
            return false;
        }

        using SafeKernelObjectHandle namedEvent = NativeMethods.OpenEventW(
            Synchronize,
            inheritHandle: false,
            name!);
        if (namedEvent.IsInvalid)
        {
            return false;
        }

        IntPtr opened = namedEvent.DangerousGetHandle();
        if (!candidateWasValid || opened == candidate)
        {
            return true;
        }

        bool sameObject = NativeMethods.CompareObjectHandles(candidate, opened);
        int compareError = Marshal.GetLastPInvokeError();
        return !sameObject && compareError == ErrorNotSameObject;
    }

    private static bool IsSentinelName(string? name)
    {
        if (name is null || !name.StartsWith(SentinelNamePrefix, StringComparison.Ordinal) ||
            name.Length != SentinelNamePrefix.Length + 32)
        {
            return false;
        }
        return name.AsSpan(SentinelNamePrefix.Length).IndexOfAnyExcept(
            "0123456789abcdef") < 0;
    }

    private static bool IsCurrentProcessInJob() => NativeMethods.IsProcessInJob(
        NativeMethods.GetCurrentProcess(),
        IntPtr.Zero,
        out bool inJob) && inJob;

    private static bool StartFixedDescendant()
    {
        string? executable = Environment.ProcessPath;
        string? dotnetRoot = Environment.GetEnvironmentVariable("DOTNET_ROOT_X64");
        if (string.IsNullOrEmpty(executable) || string.IsNullOrEmpty(dotnetRoot))
        {
            return false;
        }
        ProcessStartInfo start = new()
        {
            FileName = executable,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        start.ArgumentList.Add(InternalDescendant);
        start.ArgumentList.Add(DescendantSchema);
        start.Environment.Clear();
        start.Environment.Add("DOTNET_ROOT_X64", dotnetRoot);
        using Process? process = Process.Start(start);
        return process is not null;
    }

    private static string DomainDigest(JsonElement evidence)
    {
        byte[] canonical = StrictJson.Canonicalize(evidence);
        byte[] domain = Encoding.UTF8.GetBytes(EvidenceDomain + "\0evidence\0");
        try
        {
            return Convert.ToHexString(SHA256.HashData([.. domain, .. canonical])).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(domain);
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    internal static string ExpectedEvidenceSha256() => DomainDigest(CreateFixedEvidence());

    private static JsonElement CreateFixedEvidence() => StrictJson.ToElement(
        new Dictionary<string, object?>
        {
            ["argvExact"] = true,
            ["environmentExact"] = true,
            ["inJob"] = true,
            ["secretExact32AndEof"] = true,
            ["sentinelExcluded"] = true,
            ["stdinExact"] = true,
        });

    private static void WritePublicResult(
        bool ok,
        bool roundTrip,
        bool timeout,
        bool cancellation,
        bool jobTreeEmpty,
        string evidenceSha256)
    {
        byte[] output = StrictJson.Canonicalize(StrictJson.ToElement(
            new Dictionary<string, object?>
            {
                ["code"] = PublicCode,
                ["ok"] = ok,
                ["roundTripPassed"] = roundTrip,
                ["timeoutPassed"] = timeout,
                ["cancellationPassed"] = cancellation,
                ["jobTreeEmpty"] = jobTreeEmpty,
                ["evidenceSha256"] = evidenceSha256,
            }));
        try
        {
            Console.OpenStandardOutput().Write(output);
            Console.OpenStandardOutput().WriteByte((byte)'\n');
        }
        finally
        {
            CryptographicOperations.ZeroMemory(output);
        }
    }

    private static NativeSmokeSentinel CreateInheritableSentinel()
    {
        string name = SentinelNamePrefix + Guid.NewGuid().ToString("N");
        SecurityAttributes attributes = new()
        {
            Length = checked((uint)Marshal.SizeOf<SecurityAttributes>()),
            InheritHandle = true,
        };
        IntPtr raw = NativeMethods.CreateEventW(ref attributes, true, false, name);
        if (raw == IntPtr.Zero)
        {
            throw new OperatorException(OperatorReason.ProcessStartFailed);
        }
        SafeKernelObjectHandle handle = new(raw, ownsHandle: true);
        if (Marshal.GetLastPInvokeError() == ErrorAlreadyExists ||
            !VerifySentinelIdentity(handle, name))
        {
            handle.Dispose();
            throw new OperatorException(OperatorReason.ProcessStartFailed);
        }
        return new NativeSmokeSentinel(handle, name);
    }

    private static bool VerifySentinelIdentity(
        SafeKernelObjectHandle sentinel,
        string name)
    {
        using SafeKernelObjectHandle opened = NativeMethods.OpenEventW(
            Synchronize,
            inheritHandle: false,
            name);
        return !opened.IsInvalid && NativeMethods.CompareObjectHandles(
            sentinel.DangerousGetHandle(),
            opened.DangerousGetHandle());
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        internal uint Length;
        internal IntPtr SecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)] internal bool InheritHandle;
    }

    private sealed class NativeSmokeSentinel(
        SafeKernelObjectHandle handle,
        string name) : IDisposable
    {
        internal SafeKernelObjectHandle Handle { get; } = handle;

        internal string Name { get; } = name;

        public void Dispose() => Handle.Dispose();
    }

    private sealed class NativeSmokeLocationResolver : IFixedProcessLocationResolver
    {
        private readonly string _sentinel;
        private readonly string _sentinelName;

        internal NativeSmokeLocationResolver(IntPtr sentinel, string sentinelName)
        {
            ExecutablePath = Path.GetFullPath(Environment.ProcessPath ?? string.Empty);
            _sentinel = sentinel.ToInt64().ToString(CultureInfo.InvariantCulture);
            _sentinelName = sentinelName;
        }

        internal string ExecutablePath { get; }

        public FixedProcessLocation Resolve(
            FixedProcessOperation operation,
            FixedExecutable executable)
        {
            if (executable != FixedExecutable.ProofOperator || operation is not (
                    FixedProcessOperation.NativeSmokeRoundTrip or
                    FixedProcessOperation.NativeSmokeTimeout or
                    FixedProcessOperation.NativeSmokeCancellation))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            string dotnetRoot = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "dotnet");
            return new FixedProcessLocation(
                ExecutablePath,
                Path.GetDirectoryName(ExecutablePath) ?? throw new OperatorException(
                    OperatorReason.ProcessRejected),
                new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["DOTNET_ROOT_X64"] = dotnetRoot,
                    [SentinelHandleEnvironment] = _sentinel,
                    [SentinelNameEnvironment] = _sentinelName,
                });
        }
    }

    internal sealed class NativeSmokeBindingVerifier : IFixedProcessBindingVerifier
    {
        private readonly object _gate = new();
        private readonly IFixedFileIdentityReader _reader;
        private readonly Func<IReadOnlyList<FixedBindingPath>> _pathProvider;
        private readonly IReadOnlyList<FixedBindingPath> _baselinePaths;
        private readonly IReadOnlyDictionary<string, FixedFileIdentity> _baseline;
        private readonly string _executablePath;
        private bool _poisoned;

        internal NativeSmokeBindingVerifier(string executablePath)
            : this(
                () => ProductionFixedProcessBindingCatalog.CreateProofOperatorManagedClosure(
                    executablePath),
                new WindowsFixedFileIdentityReader(),
                executablePath)
        {
        }

        internal NativeSmokeBindingVerifier(
            IReadOnlyList<FixedBindingPath> paths,
            IFixedFileIdentityReader reader,
            string executablePath)
            : this(() => paths, reader, executablePath)
        {
        }

        internal NativeSmokeBindingVerifier(
            Func<IReadOnlyList<FixedBindingPath>> pathProvider,
            IFixedFileIdentityReader reader,
            string executablePath)
        {
            ArgumentNullException.ThrowIfNull(pathProvider);
            _pathProvider = pathProvider;
            _reader = reader;
            _executablePath = Path.GetFullPath(executablePath);
            _baselinePaths = ReadPaths();
            List<IFixedFileIdentityLease> leases = [];
            try
            {
                _baseline = OpenAll(_baselinePaths, leases);
                IReadOnlyList<FixedBindingPath> confirmedPaths = ReadPaths();
                if (!BindingPathsMatch(_baselinePaths, confirmedPaths) ||
                    leases.Any(static lease => !lease.ConfirmCurrent()))
                {
                    throw new OperatorException(OperatorReason.ProcessRejected);
                }
            }
            finally
            {
                DisposeAll(leases);
            }
        }

        public IFixedProcessBindingLease? TryAcquire(
            FixedProcessRequest request,
            FixedProcessLocation location)
        {
            lock (_gate)
            {
                if (_poisoned || request.Operation is not (
                        FixedProcessOperation.NativeSmokeRoundTrip or
                        FixedProcessOperation.NativeSmokeTimeout or
                        FixedProcessOperation.NativeSmokeCancellation) ||
                    !string.Equals(location.FileName, _executablePath, StringComparison.Ordinal))
                {
                    return null;
                }

                List<IFixedFileIdentityLease> leases = [];
                try
                {
                    IReadOnlyList<FixedBindingPath> currentPaths = ReadPaths();
                    if (!BindingPathsMatch(_baselinePaths, currentPaths))
                    {
                        _poisoned = true;
                        return null;
                    }
                    IReadOnlyDictionary<string, FixedFileIdentity> observed = OpenAll(
                        currentPaths,
                        leases);
                    if (!IdentityMapsMatch(_baseline, observed))
                    {
                        _poisoned = true;
                        DisposeAll(leases);
                        return null;
                    }
                    IReadOnlyList<FixedBindingPath> confirmedPaths = ReadPaths();
                    if (!BindingPathsMatch(_baselinePaths, confirmedPaths))
                    {
                        _poisoned = true;
                        DisposeAll(leases);
                        return null;
                    }
                    return new SmokeBindingLease(this, leases);
                }
                catch
                {
                    _poisoned = true;
                    DisposeAll(leases);
                    return null;
                }
            }
        }

        private IReadOnlyList<FixedBindingPath> ReadPaths()
        {
            IReadOnlyList<FixedBindingPath> supplied = _pathProvider();
            if (supplied.Count == 0 || supplied.Select(static value => value.LogicalId)
                    .Distinct(StringComparer.Ordinal).Count() != supplied.Count)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            return supplied.OrderBy(static value => value.LogicalId, StringComparer.Ordinal)
                .ToArray();
        }

        private IReadOnlyDictionary<string, FixedFileIdentity> OpenAll(
            IReadOnlyList<FixedBindingPath> paths,
            List<IFixedFileIdentityLease> leases)
        {
            Dictionary<string, FixedFileIdentity> observed = new(StringComparer.Ordinal);
            foreach (FixedBindingPath path in paths
                         .OrderBy(static path => path.Kind is
                             FixedBindingPathKind.DirectoryMembership or
                             FixedBindingPathKind.OutputDirectoryMembership or
                             FixedBindingPathKind.ExactDirectoryMembership ? 0 : 1)
                         .ThenBy(static path => path.Path, StringComparer.Ordinal)
                         .ThenBy(static path => path.LogicalId, StringComparer.Ordinal))
            {
                IFixedFileIdentityLease lease = _reader.OpenVerified(path);
                leases.Add(lease);
                if (!observed.TryAdd(path.LogicalId, lease.Identity))
                {
                    throw new OperatorException(OperatorReason.ProcessRejected);
                }
            }
            return observed;
        }

        private static bool IdentityMapsMatch(
            IReadOnlyDictionary<string, FixedFileIdentity> expected,
            IReadOnlyDictionary<string, FixedFileIdentity> actual) =>
            expected.Count == actual.Count && expected.All(pair =>
                actual.TryGetValue(pair.Key, out FixedFileIdentity? observed) &&
                pair.Value.Matches(observed));

        private static bool BindingPathsMatch(
            IReadOnlyList<FixedBindingPath> expected,
            IReadOnlyList<FixedBindingPath> actual) =>
            expected.Count == actual.Count && expected.Zip(actual).All(pair =>
                string.Equals(pair.First.LogicalId, pair.Second.LogicalId, StringComparison.Ordinal) &&
                string.Equals(pair.First.Path, pair.Second.Path, StringComparison.Ordinal) &&
                pair.First.Kind == pair.Second.Kind);

        private static void DisposeAll(IEnumerable<IFixedFileIdentityLease> leases)
        {
            foreach (IFixedFileIdentityLease lease in leases)
            {
                try
                {
                    lease.Dispose();
                }
                catch
                {
                }
            }
        }

        private bool Complete(IReadOnlyList<IFixedFileIdentityLease> leases)
        {
            lock (_gate)
            {
                bool stable;
                try
                {
                    IReadOnlyList<FixedBindingPath> currentPaths = ReadPaths();
                    stable = !_poisoned &&
                        BindingPathsMatch(_baselinePaths, currentPaths) &&
                        leases.Count == _baseline.Count && leases.All(lease =>
                            _baseline.TryGetValue(
                                lease.Identity.LogicalId,
                                out FixedFileIdentity? expected) &&
                            expected.Matches(lease.Identity) && lease.ConfirmCurrent());
                }
                catch
                {
                    stable = false;
                }
                if (!stable)
                {
                    _poisoned = true;
                }
                return stable;
            }
        }

        private void Poison()
        {
            lock (_gate)
            {
                _poisoned = true;
            }
        }

        private sealed class SmokeBindingLease : IFixedProcessBindingLease
        {
            private static readonly object QuarantineGate = new();
            private static readonly List<IReadOnlyList<IFixedFileIdentityLease>>
                QuarantinedLeases = [];
            private readonly object _gate = new();
            private readonly NativeSmokeBindingVerifier _owner;
            private readonly IReadOnlyList<IFixedFileIdentityLease> _leases;
            private readonly CancellationTokenSource _breakCancellation = new();
            private readonly TaskCompletionSource<bool> _break = new(
                TaskCreationOptions.RunContinuationsAsynchronously);
            private readonly IReadOnlyList<CancellationTokenRegistration> _breakRegistrations;
            private bool _preConfirmationAttempted;
            private bool _preConfirmed;
            private bool _postConfirmationAttempted;
            private bool _breakContainmentReported;
            private bool _breakProcessTreeStopped;
            private bool _disposed;

            internal SmokeBindingLease(
                NativeSmokeBindingVerifier owner,
                IReadOnlyList<IFixedFileIdentityLease> leases)
            {
                _owner = owner;
                _leases = leases;
                _breakRegistrations = leases
                    .Where(static lease => lease.BreakCancellationToken.CanBeCanceled)
                    .Select(lease => lease.BreakCancellationToken.UnsafeRegister(
                        static state => ((SmokeBindingLease)state!).ObserveBreak(),
                        this))
                    .ToArray();
                if (leases.Any(static lease => lease.IsBreakRequested))
                {
                    ObserveBreak();
                }
            }

            public Task BreakRequested => _break.Task;

            public CancellationToken BreakCancellationToken => _breakCancellation.Token;

            public bool ConfirmBeforeExecution()
            {
                lock (_gate)
                {
                    if (_disposed || _preConfirmationAttempted ||
                        _postConfirmationAttempted || RefreshBreakState())
                    {
                        return Reject();
                    }

                    _preConfirmationAttempted = true;
                    _preConfirmed = _owner.Complete(_leases);
                    return _preConfirmed && !RefreshBreakState();
                }
            }

            public bool ConfirmAfterExecution()
            {
                lock (_gate)
                {
                    if (_disposed || !_preConfirmed || _postConfirmationAttempted ||
                        RefreshBreakState())
                    {
                        return Reject();
                    }

                    _postConfirmationAttempted = true;
                    return _owner.Complete(_leases) && !RefreshBreakState();
                }
            }

            public void ReportBreakContainment(bool processTreeStopped)
            {
                lock (_gate)
                {
                    if (!RefreshBreakState())
                    {
                        return;
                    }
                    _breakContainmentReported = true;
                    _breakProcessTreeStopped = processTreeStopped;
                    if (!processTreeStopped)
                    {
                        _owner.Poison();
                    }
                }
            }

            public void Dispose()
            {
                bool quarantine;
                lock (_gate)
                {
                    if (_disposed)
                    {
                        return;
                    }
                    _disposed = true;
                    bool breakRequested = RefreshBreakState();
                    if (!_postConfirmationAttempted || breakRequested)
                    {
                        _owner.Poison();
                    }
                    quarantine = breakRequested &&
                        (!_breakContainmentReported || !_breakProcessTreeStopped);
                }
                foreach (CancellationTokenRegistration registration in _breakRegistrations)
                {
                    registration.Dispose();
                }
                _breakCancellation.Dispose();
                if (quarantine)
                {
                    lock (QuarantineGate)
                    {
                        QuarantinedLeases.Add(_leases);
                    }
                    return;
                }
                DisposeAll(_leases);
            }

            private bool Reject()
            {
                _owner.Poison();
                return false;
            }

            private bool RefreshBreakState()
            {
                if (_break.Task.IsCompleted)
                {
                    return true;
                }
                if (_leases.Any(static lease => lease.IsBreakRequested))
                {
                    ObserveBreak();
                }
                return _break.Task.IsCompleted;
            }

            private void ObserveBreak()
            {
                _owner.Poison();
                _break.TrySetResult(true);
                try
                {
                    _breakCancellation.Cancel();
                }
                catch
                {
                }
            }
        }
    }

    private sealed class RecordingJobFactory : IKillOnCloseJobFactory
    {
        private readonly WindowsKillOnCloseJobFactory _inner = new();

        internal bool SawDescendant { get; private set; }

        internal bool LastFinalAccountingZero { get; private set; }

        internal bool AllFinalAccountingZero { get; private set; } = true;

        internal bool LastTerminationObservedActiveProcesses { get; private set; }

        public IKillOnCloseJob? TryCreate()
        {
            LastTerminationObservedActiveProcesses = false;
            IKillOnCloseJob? inner = _inner.TryCreate();
            return inner is null ? null : new RecordingJob(this, inner);
        }

        private sealed class RecordingJob(
            RecordingJobFactory owner,
            IKillOnCloseJob inner) : IKillOnCloseJob
        {
            public bool TryAssign(IFixedChildProcess process) => inner.TryAssign(process);

            public bool TryTerminate()
            {
                bool active = inner.TryReadAccounting(out JobAccountingSnapshot before) &&
                    before.ActiveProcesses > 0;
                owner.LastTerminationObservedActiveProcesses |= active;
                if (active)
                {
                    owner.SawDescendant = true;
                }
                return inner.TryTerminate();
            }

            public bool TryReadAccounting(out JobAccountingSnapshot snapshot)
            {
                bool read = inner.TryReadAccounting(out snapshot);
                if (read && snapshot.ActiveProcesses > 1)
                {
                    owner.SawDescendant = true;
                }
                if (read && snapshot.ActiveProcesses == 0)
                {
                    owner.LastFinalAccountingZero = true;
                }
                return read;
            }

            public bool TryClose()
            {
                bool zero = inner.TryReadAccounting(out JobAccountingSnapshot snapshot) &&
                    snapshot.ActiveProcesses == 0;
                owner.LastFinalAccountingZero = zero;
                owner.AllFinalAccountingZero &= zero;
                return inner.TryClose();
            }

            public void Dispose() => inner.Dispose();
        }
    }

    private static class NativeMethods
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetHandleInformation(IntPtr handle, out uint flags);

        [DllImport("kernel32.dll")]
        internal static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool IsProcessInJob(
            IntPtr process,
            IntPtr job,
            [MarshalAs(UnmanagedType.Bool)] out bool result);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern IntPtr CreateEventW(
            ref SecurityAttributes eventAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool manualReset,
            [MarshalAs(UnmanagedType.Bool)] bool initialState,
            string? name);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern SafeKernelObjectHandle OpenEventW(
            uint desiredAccess,
            [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
            string name);

        [DllImport("kernelbase.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CompareObjectHandles(IntPtr first, IntPtr second);
    }
}
