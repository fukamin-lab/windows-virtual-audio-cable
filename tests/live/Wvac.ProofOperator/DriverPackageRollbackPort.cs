using System.Security.Cryptography;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal sealed record InstalledDriverPackageReadback(
    DriverPackageReadbackState State)
{
    public override string ToString() => nameof(InstalledDriverPackageReadback);
}

internal interface IInstalledDriverPackageReader
{
    InstalledDriverPackageReadback ReadExact(
        string publishedInf,
        string expectedInstalledInfSha256);
}

internal interface IDriverPackageRollbackProcessSession : IDisposable
{
    ValueTask<ProcessExecutionResult> RunAsync(
        FixedProcessRequest request,
        CancellationToken cancellationToken);
}

internal interface IDriverPackageRollbackProcessSessionFactory
{
    ValueTask<IDriverPackageRollbackProcessSession?> OpenAsync(
        string expectedPinSetSha256,
        CancellationToken cancellationToken);
}

internal sealed class WindowsDriverPackageRollbackPort : IDriverPackageRollbackPort
{
    private const string ReadbackSchema =
        "WVAC_PRODUCTION_DRIVER_PACKAGE_ROLLBACK_READBACK_V1";
    private const string ReadinessEvidenceSchema =
        "WVAC_PRODUCTION_DRIVER_PACKAGE_ROLLBACK_READINESS_V1";
    private const string ForwardId = "install-driver-package";
    private const string InverseId = "delete-driver-package";
    private const string SelectorType = "driver-package";
    private const string DeviceInstancePrefix = "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_";
    private const string Provider = "Fukamin Lab";
    private const string OriginalInf = "VirtualAudioCable.inf";
    private static readonly string EmptySha256 = StrictJson.Sha256Hex([]);

    private readonly IDriverPackageRollbackProcessSessionFactory _sessionFactory;
    private readonly IInstalledDriverPackageReader _installedPackageReader;

    internal WindowsDriverPackageRollbackPort()
        : this(
            new ProductionDriverPackageRollbackProcessSessionFactory(),
            new WindowsInstalledDriverPackageReader())
    {
    }

    internal WindowsDriverPackageRollbackPort(
        IDriverPackageRollbackProcessSessionFactory sessionFactory,
        IInstalledDriverPackageReader installedPackageReader)
    {
        _sessionFactory = sessionFactory ??
            throw new ArgumentNullException(nameof(sessionFactory));
        _installedPackageReader = installedPackageReader ??
            throw new ArgumentNullException(nameof(installedPackageReader));
    }

    internal bool UsesExactProductionDependencies() =>
        _sessionFactory.GetType() ==
            typeof(ProductionDriverPackageRollbackProcessSessionFactory) &&
        _installedPackageReader.GetType() == typeof(WindowsInstalledDriverPackageReader) &&
        ((WindowsInstalledDriverPackageReader)_installedPackageReader)
            .UsesExactWindowsIdentityReader();

    public async ValueTask<DriverPackageRollbackObservation> DeleteOnceAndReadBackAsync(
        ExactRollbackSelector selector,
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(selector);
        if (!ContractPatterns.IsSha256(expectedPinSetSha256))
        {
            return Observation(
                DriverPackageRollbackInvocation.OutcomeUnknown,
                actionExitCode: null,
                rebootRequired: false,
                DriverPackageReadbackState.Unknown,
                ProcessEvidence.Empty,
                readinessSha256: EmptySha256);
        }

        DriverPackageSelector parsed;
        try
        {
            parsed = ParseSelector(selector);
        }
        catch (Exception exception) when (exception is OperatorException or ReceiptException)
        {
            return Observation(
                DriverPackageRollbackInvocation.OutcomeUnknown,
                actionExitCode: null,
                rebootRequired: false,
                DriverPackageReadbackState.SelectorMismatch,
                ProcessEvidence.Empty,
                readinessSha256: EmptySha256);
        }

        IDriverPackageRollbackProcessSession? opened;
        try
        {
            opened = await _sessionFactory.OpenAsync(
                expectedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            opened = null;
        }
        if (opened is null)
        {
            return Observation(
                DriverPackageRollbackInvocation.OutcomeUnknown,
                actionExitCode: null,
                rebootRequired: false,
                DriverPackageReadbackState.Unknown,
                ProcessEvidence.Empty,
                readinessSha256: EmptySha256);
        }

        using (opened)
        {
            InstalledDriverPackageReadback before = _installedPackageReader.ReadExact(
                parsed.PublishedInf,
                parsed.InstalledInfSha256);
            if (before.State is DriverPackageReadbackState.Unknown or
                DriverPackageReadbackState.SelectorMismatch)
            {
                return Observation(
                    DriverPackageRollbackInvocation.OutcomeUnknown,
                    actionExitCode: null,
                    rebootRequired: false,
                    before.State,
                    ProcessEvidence.Empty,
                    readinessSha256: EmptySha256);
            }

            if (before.State == DriverPackageReadbackState.Absent)
            {
                DriverPackageReadinessReadback readiness = await ReadReadinessAsync(
                    opened,
                    cancellationToken).ConfigureAwait(false);
                DriverPackageReadbackState state = readiness.IsKnownClean
                    ? DriverPackageReadbackState.Absent
                    : readiness.Valid
                        ? DriverPackageReadbackState.Residue
                        : DriverPackageReadbackState.Unknown;
                return Observation(
                    readiness.IsKnownClean
                        ? DriverPackageRollbackInvocation.NotNeeded
                        : DriverPackageRollbackInvocation.OutcomeUnknown,
                    actionExitCode: null,
                    rebootRequired: false,
                    state,
                    ProcessEvidence.Empty,
                    readiness.Sha256);
            }

            FixedProcessRequest request;
            try
            {
                request = FixedProcessCatalog.CreateDeleteDriverPackage(parsed.PublishedInf);
            }
            catch (OperatorException)
            {
                return Observation(
                    DriverPackageRollbackInvocation.OutcomeUnknown,
                    actionExitCode: null,
                    rebootRequired: false,
                    DriverPackageReadbackState.Unknown,
                    ProcessEvidence.Empty,
                    readinessSha256: EmptySha256);
            }

            using ProcessExecutionResult deletion = await opened.RunAsync(
                request,
                cancellationToken).ConfigureAwait(false);
            ProcessEvidence processEvidence = ProcessEvidence.From(deletion);
            bool stableExit = deletion.Status == ProcessExecutionStatus.Completed &&
                deletion.ExitCode is >= 0 and <= 65_535 &&
                !deletion.ProcessMayBeAlive &&
                !deletion.ExitDrainUncertain &&
                deletion.ProcessMayHaveRun;
            if (!stableExit)
            {
                InstalledDriverPackageReadback afterUncertain =
                    _installedPackageReader.ReadExact(
                        parsed.PublishedInf,
                        parsed.InstalledInfSha256);
                DriverPackageReadinessReadback uncertainReadiness =
                    deletion.ProcessMayBeAlive
                        ? DriverPackageReadinessReadback.Unknown
                        : await ReadReadinessAsync(
                            opened,
                            cancellationToken).ConfigureAwait(false);
                return Observation(
                    DriverPackageRollbackInvocation.OutcomeUnknown,
                    actionExitCode: null,
                    rebootRequired: false,
                    CombineReadback(afterUncertain, uncertainReadiness),
                    processEvidence,
                    uncertainReadiness.Sha256);
            }

            int exitCode = deletion.ExitCode!.Value;
            DriverPackageRollbackInvocation invocation = exitCode is 0 or 3010
                ? DriverPackageRollbackInvocation.Succeeded
                : DriverPackageRollbackInvocation.Failed;
            bool rebootRequired = exitCode == 3010;
            InstalledDriverPackageReadback after = _installedPackageReader.ReadExact(
                parsed.PublishedInf,
                parsed.InstalledInfSha256);
            DriverPackageReadinessReadback postReadiness = await ReadReadinessAsync(
                opened,
                cancellationToken).ConfigureAwait(false);
            DriverPackageReadbackState postState = CombineReadback(after, postReadiness);
            return Observation(
                invocation,
                exitCode,
                rebootRequired,
                postState,
                processEvidence,
                postReadiness.Sha256);
        }
    }

    private static DriverPackageReadbackState CombineReadback(
        InstalledDriverPackageReadback installedInf,
        DriverPackageReadinessReadback readiness)
    {
        if (installedInf.State is DriverPackageReadbackState.Unknown or
            DriverPackageReadbackState.SelectorMismatch)
        {
            return installedInf.State;
        }
        if (!readiness.Valid)
        {
            return DriverPackageReadbackState.Unknown;
        }
        if (installedInf.State == DriverPackageReadbackState.Absent)
        {
            return readiness.IsKnownClean
                ? DriverPackageReadbackState.Absent
                : DriverPackageReadbackState.Residue;
        }
        return DriverPackageReadbackState.Exact;
    }

    private static async ValueTask<DriverPackageReadinessReadback> ReadReadinessAsync(
        IDriverPackageRollbackProcessSession session,
        CancellationToken cancellationToken)
    {
        try
        {
            using ProcessExecutionResult result = await session.RunAsync(
                FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
                cancellationToken).ConfigureAwait(false);
            if (result.Status != ProcessExecutionStatus.Completed ||
                result.ExitCode != 0 ||
                result.Stdout.Length == 0 ||
                result.StdoutBytes != result.Stdout.LongLength ||
                !string.Equals(
                    result.StdoutSha256,
                    StrictJson.Sha256Hex(result.Stdout),
                    StringComparison.Ordinal) ||
                result.StderrBytes != 0 ||
                !string.Equals(result.StderrSha256, EmptySha256, StringComparison.Ordinal) ||
                result.ProcessMayBeAlive ||
                result.ExitDrainUncertain ||
                !result.ProcessMayHaveRun)
            {
                return DriverPackageReadinessReadback.Unknown;
            }

            JsonElement root = ParseSingleJsonLine(result.Stdout);
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("code", out JsonElement code) ||
                StrictJson.RequireString(code, 32) != "WVAC_READINESS_V1" ||
                !root.TryGetProperty("mutatesSystem", out JsonElement mutatesSystem) ||
                StrictJson.RequireBoolean(mutatesSystem))
            {
                return DriverPackageReadinessReadback.Unknown;
            }

            int? targetDeviceCount = ReadNullableInteger(root, "targetDeviceCount");
            int? targetPackageCount = ReadNullableInteger(
                root,
                "targetDriverPackageCount");
            int? targetServiceCount = ReadNullableInteger(root, "targetServiceCount");
            bool? targetServiceKeyPresent = ReadNullableBoolean(
                root,
                "targetServiceKeyPresent");
            int? targetStoreFolderCount = ReadNullableInteger(
                root,
                "targetDriverStoreFolderCount");
            bool? targetLegacyBinaryPresent = ReadNullableBoolean(
                root,
                "targetLegacyDriverBinaryPresent");
            bool valid = targetDeviceCount.HasValue &&
                targetPackageCount.HasValue &&
                targetServiceCount.HasValue &&
                targetServiceKeyPresent.HasValue &&
                targetStoreFolderCount.HasValue &&
                targetLegacyBinaryPresent.HasValue;
            bool clean = valid &&
                targetDeviceCount == 0 &&
                targetPackageCount == 0 &&
                targetServiceCount == 0 &&
                targetServiceKeyPresent == false &&
                targetStoreFolderCount == 0 &&
                targetLegacyBinaryPresent == false;
            JsonElement privacySafe = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["schema"] = ReadinessEvidenceSchema,
                ["valid"] = valid,
                ["clean"] = clean,
                ["targetDeviceCount"] = targetDeviceCount,
                ["targetDriverPackageCount"] = targetPackageCount,
                ["targetServiceCount"] = targetServiceCount,
                ["targetServiceKeyPresent"] = targetServiceKeyPresent,
                ["targetDriverStoreFolderCount"] = targetStoreFolderCount,
                ["targetLegacyDriverBinaryPresent"] = targetLegacyBinaryPresent,
            });
            return new DriverPackageReadinessReadback(
                valid,
                clean,
                CanonicalSha256(privacySafe));
        }
        catch
        {
            return DriverPackageReadinessReadback.Unknown;
        }
    }

    private static JsonElement ParseSingleJsonLine(byte[] stdout)
    {
        if (stdout.Length < 3 || stdout[^1] != (byte)'\n')
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        int length = stdout.Length - 1;
        if (length > 0 && stdout[length - 1] == (byte)'\r')
        {
            length--;
        }
        if (length <= 0 ||
            stdout.AsSpan(0, length).IndexOfAny((byte)'\r', (byte)'\n') >= 0)
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }

        byte[] line = stdout.AsSpan(0, length).ToArray();
        try
        {
            using JsonDocument document = StrictJson.Parse(line);
            return document.RootElement.Clone();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(line);
        }
    }

    private static int? ReadNullableInteger(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out JsonElement value))
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        return value.ValueKind == JsonValueKind.Null
            ? null
            : StrictJson.RequireInteger(value, 0, 1_000_000);
    }

    private static bool? ReadNullableBoolean(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out JsonElement value))
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        return value.ValueKind == JsonValueKind.Null
            ? null
            : StrictJson.RequireBoolean(value);
    }

    private static DriverPackageSelector ParseSelector(ExactRollbackSelector owner)
    {
        JsonElement selector = owner.CloneJsonElement();
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            selector,
            "schema",
            "runId",
            "manifestSha256",
            "forwardId",
            "inverseId",
            "targetScopeSha256",
            "sourceAndPackageBindingSha256",
            "selectorType",
            "selectorData");
        _ = StrictJson.RequireLiteral(value["schema"], ContractConstants.RollbackSelectorSchema);
        string runId = StrictJson.RequireRunId(value["runId"]);
        _ = StrictJson.RequireSha256(value["manifestSha256"]);
        _ = StrictJson.RequireLiteral(value["forwardId"], ForwardId);
        _ = StrictJson.RequireLiteral(value["inverseId"], InverseId);
        _ = StrictJson.RequireSha256(value["targetScopeSha256"]);
        _ = StrictJson.RequireSha256(value["sourceAndPackageBindingSha256"]);
        _ = StrictJson.RequireLiteral(value["selectorType"], SelectorType);

        Dictionary<string, JsonElement> data = StrictJson.RequireObject(
            value["selectorData"],
            "deviceInstanceId",
            "publishedInf",
            "provider",
            "originalInf",
            "installedInfSha256");
        string deviceInstanceId = StrictJson.RequireString(data["deviceInstanceId"], 256);
        string publishedInf = StrictJson.RequireString(data["publishedInf"], 32);
        string provider = StrictJson.RequireString(data["provider"], 64);
        string originalInf = StrictJson.RequireString(data["originalInf"], 64);
        string installedInfSha256 = StrictJson.RequireSha256(data["installedInfSha256"]);
        if (!Guid.TryParseExact(runId, "D", out Guid parsedRunId) ||
            !string.Equals(
                deviceInstanceId,
                DeviceInstancePrefix + parsedRunId.ToString("N").ToUpperInvariant(),
                StringComparison.Ordinal) ||
            !ContractPatterns.IsPublishedInf(publishedInf) ||
            !string.Equals(provider, Provider, StringComparison.Ordinal) ||
            !string.Equals(originalInf, OriginalInf, StringComparison.Ordinal))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        return new DriverPackageSelector(publishedInf, installedInfSha256);
    }

    private static DriverPackageRollbackObservation Observation(
        DriverPackageRollbackInvocation invocation,
        int? actionExitCode,
        bool rebootRequired,
        DriverPackageReadbackState readbackState,
        ProcessEvidence processEvidence,
        string readinessSha256)
    {
        int? normalizedExitCode = actionExitCode is >= 0 and <= 65_535
            ? actionExitCode
            : null;
        JsonElement privacySafe = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ReadbackSchema,
            ["invocation"] = invocation.ToString(),
            ["actionExitCode"] = normalizedExitCode,
            ["rebootRequired"] = rebootRequired,
            ["readbackState"] = readbackState.ToString(),
            ["processStatus"] = processEvidence.Status,
            ["processStdoutSha256"] = processEvidence.StdoutSha256,
            ["processStderrSha256"] = processEvidence.StderrSha256,
            ["readinessSha256"] = ContractPatterns.IsSha256(readinessSha256)
                ? readinessSha256
                : EmptySha256,
        });
        return new DriverPackageRollbackObservation(
            invocation,
            normalizedExitCode,
            rebootRequired,
            readbackState,
            CanonicalSha256(privacySafe));
    }

    private static string CanonicalSha256(JsonElement element)
    {
        byte[] canonical = StrictJson.Canonicalize(element);
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private sealed record DriverPackageSelector(
        string PublishedInf,
        string InstalledInfSha256)
    {
        public override string ToString() => nameof(DriverPackageSelector);
    }

    private sealed record DriverPackageReadinessReadback(
        bool Valid,
        bool IsKnownClean,
        string Sha256)
    {
        internal static DriverPackageReadinessReadback Unknown { get; } = new(
            Valid: false,
            IsKnownClean: false,
            EmptySha256);
    }

    private sealed record ProcessEvidence(
        string Status,
        string StdoutSha256,
        string StderrSha256)
    {
        internal static ProcessEvidence Empty { get; } = new(
            "NotExecuted",
            EmptySha256,
            EmptySha256);

        internal static ProcessEvidence From(ProcessExecutionResult result) => new(
            result.Status.ToString(),
            ContractPatterns.IsSha256(result.StdoutSha256)
                ? result.StdoutSha256
                : EmptySha256,
            ContractPatterns.IsSha256(result.StderrSha256)
                ? result.StderrSha256
                : EmptySha256);
    }
}

internal sealed class WindowsInstalledDriverPackageReader : IInstalledDriverPackageReader
{
    private readonly IFixedFileIdentityReader _identityReader;

    internal WindowsInstalledDriverPackageReader()
        : this(new WindowsFixedFileIdentityReader())
    {
    }

    internal WindowsInstalledDriverPackageReader(IFixedFileIdentityReader identityReader)
    {
        _identityReader = identityReader ?? throw new ArgumentNullException(nameof(identityReader));
    }

    internal bool UsesExactWindowsIdentityReader() =>
        _identityReader.GetType() == typeof(WindowsFixedFileIdentityReader);

    public InstalledDriverPackageReadback ReadExact(
        string publishedInf,
        string expectedInstalledInfSha256)
    {
        if (!OperatingSystem.IsWindows() ||
            !ContractPatterns.IsPublishedInf(publishedInf) ||
            !ContractPatterns.IsSha256(expectedInstalledInfSha256))
        {
            return new InstalledDriverPackageReadback(DriverPackageReadbackState.Unknown);
        }

        try
        {
            string systemDirectory = Path.GetFullPath(Environment.SystemDirectory);
            string systemRoot = Path.GetFullPath(
                Directory.GetParent(systemDirectory)?.FullName ?? string.Empty);
            string infRoot = Path.GetFullPath(Path.Combine(systemRoot, "INF"));
            string path = Path.GetFullPath(Path.Combine(infRoot, publishedInf));
            DirectoryInfo infDirectory = new(infRoot);
            if (!string.Equals(
                    Path.GetDirectoryName(path),
                    infRoot,
                    StringComparison.OrdinalIgnoreCase) ||
                !infDirectory.Exists ||
                (infDirectory.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return new InstalledDriverPackageReadback(
                    DriverPackageReadbackState.SelectorMismatch);
            }

            bool opened = false;
            for (int sample = 0; sample < 2; sample++)
            {
                try
                {
                    using Microsoft.Win32.SafeHandles.SafeFileHandle presence = File.OpenHandle(
                        path,
                        FileMode.Open,
                        FileAccess.Read,
                        FileShare.Read | FileShare.Write | FileShare.Delete,
                        FileOptions.None);
                    opened = true;
                    break;
                }
                catch (Exception exception) when (exception is FileNotFoundException or
                    DirectoryNotFoundException)
                {
                    if (sample == 1)
                    {
                        return new InstalledDriverPackageReadback(
                            DriverPackageReadbackState.Absent);
                    }
                }
                catch
                {
                    return new InstalledDriverPackageReadback(
                        DriverPackageReadbackState.Unknown);
                }
            }
            if (!opened)
            {
                return new InstalledDriverPackageReadback(DriverPackageReadbackState.Unknown);
            }

            using IFixedFileIdentityLease lease = _identityReader.OpenVerified(
                new FixedBindingPath(
                    "driver-package-rollback/installed-inf",
                    path,
                    FixedBindingPathKind.File));
            if (!lease.ConfirmCurrent())
            {
                return new InstalledDriverPackageReadback(DriverPackageReadbackState.Unknown);
            }
            return new InstalledDriverPackageReadback(
                string.Equals(
                    lease.Identity.Sha256,
                    expectedInstalledInfSha256,
                    StringComparison.Ordinal)
                    ? DriverPackageReadbackState.Exact
                    : DriverPackageReadbackState.SelectorMismatch);
        }
        catch
        {
            return new InstalledDriverPackageReadback(DriverPackageReadbackState.Unknown);
        }
    }
}

internal sealed class ProductionDriverPackageRollbackProcessSessionFactory :
    IDriverPackageRollbackProcessSessionFactory
{
    private int _openAttempted;

    public async ValueTask<IDriverPackageRollbackProcessSession?> OpenAsync(
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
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
            return new ProductionDriverPackageRollbackProcessSession(session);
        }
        catch
        {
            session.Dispose();
            throw;
        }
        finally
        {
            if (first is not null)
            {
                CryptographicOperations.ZeroMemory(first);
            }
            if (second is not null)
            {
                CryptographicOperations.ZeroMemory(second);
            }
        }
    }
}

internal sealed class ProductionDriverPackageRollbackProcessSession :
    IDriverPackageRollbackProcessSession
{
    private PinBoundProcessSession? _session;

    internal ProductionDriverPackageRollbackProcessSession(PinBoundProcessSession session)
    {
        _session = session ?? throw new ArgumentNullException(nameof(session));
    }

    public ValueTask<ProcessExecutionResult> RunAsync(
        FixedProcessRequest request,
        CancellationToken cancellationToken) => (_session ??
            throw new OperatorException(OperatorReason.PinGateFailed))
        .RunAsync(request, cancellationToken);

    public void Dispose()
    {
        PinBoundProcessSession? session = Interlocked.Exchange(ref _session, null);
        session?.Dispose();
    }
}
