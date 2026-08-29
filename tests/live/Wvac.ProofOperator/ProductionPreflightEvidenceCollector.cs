using System.Security.Cryptography;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal enum PreflightProcessStep
{
    RootAbsentStart,
    ReadinessFirst,
    ReadinessSecond,
    BaselineSnapshotFirst,
    BaselineSnapshotSecond,
    DiagnosticProbeFirst,
    DiagnosticProbeSecond,
    TargetAbsentAttestor,
    ObserverPreflight,
    OrdinarySnapshotBefore,
    OrdinaryAudioSmoke,
    OrdinarySnapshotAfter,
    OrdinaryObserver,
    LiveAudioSelftest,
    ProtectedReceiptsSelftest,
    RootAbsentEnd,
}

internal sealed class RetainedPreflightPinSamples : IDisposable
{
    private byte[]? _first;
    private byte[]? _second;

    internal RetainedPreflightPinSamples(byte[] first, byte[] second)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        if (first.Length == 0 || second.Length == 0)
        {
            CryptographicOperations.ZeroMemory(first);
            CryptographicOperations.ZeroMemory(second);
            throw new OperatorException(OperatorReason.PinGateFailed);
        }

        _first = first;
        _second = second;
    }

    internal byte[] First => _first ??
        throw new OperatorException(OperatorReason.PinGateFailed);

    internal byte[] Second => _second ??
        throw new OperatorException(OperatorReason.PinGateFailed);

    public void Dispose()
    {
        if (_first is not null)
        {
            CryptographicOperations.ZeroMemory(_first);
            _first = null;
        }
        if (_second is not null)
        {
            CryptographicOperations.ZeroMemory(_second);
            _second = null;
        }
    }
}

internal interface IPreflightPinBoundProcessSession : IDisposable
{
    string ApprovedPinSetSha256 { get; }

    RetainedPreflightPinSamples RetainPinSamples();

    ValueTask<ProcessExecutionResult> RunAsync(
        PreflightProcessStep step,
        ReadOnlyMemory<byte> privacyDigestKey,
        CancellationToken cancellationToken);
}

internal interface IPreflightPinBoundProcessSessionFactory
{
    ValueTask<IPreflightPinBoundProcessSession?> OpenAsync(
        string expectedPinSetSha256,
        CancellationToken cancellationToken);
}

internal sealed class ProductionPreflightPinBoundProcessSessionFactory :
    IPreflightPinBoundProcessSessionFactory
{
    private readonly PinBoundProcessBindingController _controller;
    private readonly IFixedProcessRunner _runner;
    private int _openAttempted;

    internal ProductionPreflightPinBoundProcessSessionFactory(
        PinBoundProcessBindingController controller,
        IFixedProcessRunner runner)
    {
        _controller = controller ?? throw new ArgumentNullException(nameof(controller));
        _runner = runner ?? throw new ArgumentNullException(nameof(runner));
    }

    public async ValueTask<IPreflightPinBoundProcessSession?> OpenAsync(
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _openAttempted, 1) != 0)
        {
            _controller.Poison();
            return null;
        }

        try
        {
            PinBoundProcessSession? session = await PinBoundProcessSessionFactory.CreateAsync(
                expectedPinSetSha256,
                _controller,
                _runner,
                cancellationToken).ConfigureAwait(false);
            if (session is null)
            {
                return null;
            }

            try
            {
                return new ProductionPreflightPinBoundProcessSession(session);
            }
            catch
            {
                session.Dispose();
                throw;
            }
        }
        catch
        {
            _controller.Poison();
            throw;
        }
    }
}

internal sealed class ProductionPreflightPinBoundProcessSession :
    IPreflightPinBoundProcessSession
{
    private readonly object _gate = new();
    private PinBoundProcessSession? _session;
    private bool _pinSamplesTransferred;

    internal ProductionPreflightPinBoundProcessSession(PinBoundProcessSession session)
    {
        _session = session ?? throw new ArgumentNullException(nameof(session));
    }

    public string ApprovedPinSetSha256
    {
        get
        {
            lock (_gate)
            {
                return RequireSession().ApprovedPinSetSha256;
            }
        }
    }

    public RetainedPreflightPinSamples RetainPinSamples()
    {
        lock (_gate)
        {
            if (_pinSamplesTransferred)
            {
                throw new OperatorException(OperatorReason.PinGateFailed);
            }

            (byte[] first, byte[] second) = RequireSession().TransferPinSamples();
            _pinSamplesTransferred = true;
            try
            {
                return new RetainedPreflightPinSamples(first, second);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(first);
                CryptographicOperations.ZeroMemory(second);
                throw;
            }
        }
    }

    public ValueTask<ProcessExecutionResult> RunAsync(
        PreflightProcessStep step,
        ReadOnlyMemory<byte> privacyDigestKey,
        CancellationToken cancellationToken)
    {
        PinBoundProcessSession session;
        lock (_gate)
        {
            if (!_pinSamplesTransferred)
            {
                throw new OperatorException(OperatorReason.PinGateFailed);
            }
            session = RequireSession();
        }

        FixedProcessRequest request = CreateRequest(step, privacyDigestKey.Span);
        return session.RunAsync(request, cancellationToken);
    }

    internal static FixedProcessRequest CreateRequest(
        PreflightProcessStep step,
        ReadOnlySpan<byte> privacyDigestKey)
    {
        bool keyed = step is PreflightProcessStep.BaselineSnapshotFirst or
            PreflightProcessStep.BaselineSnapshotSecond or
            PreflightProcessStep.OrdinarySnapshotBefore or
            PreflightProcessStep.OrdinarySnapshotAfter;
        if ((keyed && privacyDigestKey.Length != 32) ||
            (!keyed && !privacyDigestKey.IsEmpty))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        FixedProcessOperation operation = step switch
        {
            PreflightProcessStep.RootAbsentStart or PreflightProcessStep.RootAbsentEnd =>
                FixedProcessOperation.ProtectedReceiptsRootAbsent,
            PreflightProcessStep.ReadinessFirst or PreflightProcessStep.ReadinessSecond =>
                FixedProcessOperation.CollectReadiness,
            PreflightProcessStep.BaselineSnapshotFirst or
            PreflightProcessStep.BaselineSnapshotSecond or
            PreflightProcessStep.OrdinarySnapshotBefore or
            PreflightProcessStep.OrdinarySnapshotAfter =>
                FixedProcessOperation.LiveAudioSnapshotDigest,
            PreflightProcessStep.DiagnosticProbeFirst or
            PreflightProcessStep.DiagnosticProbeSecond =>
                FixedProcessOperation.LiveAudioProbe,
            PreflightProcessStep.TargetAbsentAttestor =>
                FixedProcessOperation.LiveAudioTargetAbsentAttestorSmoke,
            PreflightProcessStep.ObserverPreflight or PreflightProcessStep.OrdinaryObserver =>
                FixedProcessOperation.ChappyObserverPreflight,
            PreflightProcessStep.OrdinaryAudioSmoke =>
                FixedProcessOperation.LiveAudioOrdinaryAudioSmoke,
            PreflightProcessStep.LiveAudioSelftest => FixedProcessOperation.LiveAudioSelftest,
            PreflightProcessStep.ProtectedReceiptsSelftest =>
                FixedProcessOperation.ProtectedReceiptsSelftest,
            _ => throw new OperatorException(OperatorReason.ProcessRejected),
        };
        return FixedProcessCatalog.Create(operation, privacyDigestKey);
    }

    public void Dispose()
    {
        PinBoundProcessSession? session;
        lock (_gate)
        {
            session = _session;
            _session = null;
        }
        session?.Dispose();
    }

    private PinBoundProcessSession RequireSession() => _session ??
        throw new OperatorException(OperatorReason.PinGateFailed);
}

internal sealed class ProductionPreflightEvidenceCollector : IPreflightEvidenceCollector
{
    private const string EmptySha256 =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private static readonly string[] ReadinessNames =
    [
        "code", "platformReady", "administrator", "devgenReady", "inf2catReady",
        "signtoolReady", "pnputilPresent", "toolsReady", "packagePresent",
        "packageMatchesX64Build", "targetDeviceCount", "targetDriverPackageCount",
        "targetServiceCount", "targetServiceKeyPresent", "targetDriverStoreFolderCount",
        "targetLegacyDriverBinaryPresent", "targetCertificateSelectorKnown",
        "targetCertificateCount", "targetCertificatePrivateKeyCount",
        "legacyTestCertificateFamilyReadSucceeded", "legacyTestCertificateStoreEntryCount",
        "legacyTestCertificateUniquePublicCount", "legacyTestCertificatePrivateKeyCount",
        "secureBootReadSucceeded", "secureBoot", "hvciReadSucceeded", "hvciConfigured",
        "hvciRunning", "virtualizationBasedSecurityStatus", "kernelCodeIntegrityPolicyStatus",
        "userModeCodeIntegrityPolicyStatus", "codeIntegrityRuntimeReadSucceeded",
        "codeIntegrityRuntimeEnabled", "testSigningRuntimeEnabled", "hvciKmciRuntimeEnabled",
        "hvciKmciAuditModeEnabled", "hvciKmciStrictModeEnabled", "bitLockerReadSucceeded",
        "bitLockerProtection", "bitLockerVolumeStatus", "bitLockerLockStatus",
        "bitLockerEncryptionPercentage", "bitLockerRecoveryPasswordProtectorReadSucceeded",
        "bitLockerRecoveryPasswordProtectorCount", "bcdReadSucceeded",
        "bcdTestSigningElementPresent", "bcdTestSigningValue",
        "bcdNoIntegrityChecksElementPresent", "bcdNoIntegrityChecksValue",
        "cbsPendingRebootReadSucceeded", "cbsPendingReboot",
        "windowsUpdatePendingRebootReadSucceeded", "windowsUpdatePendingReboot",
        "pendingFileRenameReadSucceeded", "pendingFileRenameOperationCount",
        "pendingFileRenameMentionsTarget", "pendingRebootReadSucceeded", "pendingReboot",
        "manualSigningPrechecksStatus", "installReadinessStatus", "mutatesSystem",
    ];

    private readonly IPreflightPinBoundProcessSessionFactory _sessionFactory;
    private readonly Func<byte[]> _createPrivacyDigestKey;

    internal ProductionPreflightEvidenceCollector(
        IPreflightPinBoundProcessSessionFactory sessionFactory)
        : this(sessionFactory, static () => RandomNumberGenerator.GetBytes(32))
    {
    }

    internal ProductionPreflightEvidenceCollector(
        IPreflightPinBoundProcessSessionFactory sessionFactory,
        Func<byte[]> createPrivacyDigestKey)
    {
        _sessionFactory = sessionFactory ?? throw new ArgumentNullException(nameof(sessionFactory));
        _createPrivacyDigestKey = createPrivacyDigestKey ??
            throw new ArgumentNullException(nameof(createPrivacyDigestKey));
    }

    public async ValueTask<RawPreflightCollectionResult> CollectAsync(
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
        if (!ContractPatterns.IsSha256(expectedPinSetSha256))
        {
            return RawPreflightCollectionResult.Unavailable(OperatorReason.PinGateFailed);
        }

        byte[]? privacyDigestKey = null;
        try
        {
            IPreflightPinBoundProcessSession? opened = await _sessionFactory.OpenAsync(
                expectedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
            if (opened is null)
            {
                return RawPreflightCollectionResult.Unavailable(OperatorReason.PinGateFailed);
            }

            using (opened)
            {
                if (!string.Equals(
                        opened.ApprovedPinSetSha256,
                        expectedPinSetSha256,
                        StringComparison.Ordinal))
                {
                    return RawPreflightCollectionResult.Unavailable(OperatorReason.PinGateFailed);
                }

                JsonElement firstPin;
                JsonElement secondPin;
                using (RetainedPreflightPinSamples pins = opened.RetainPinSamples())
                {
                    firstPin = ParsePinSample(pins.First, expectedPinSetSha256);
                    secondPin = ParsePinSample(pins.Second, expectedPinSetSha256);
                    if (!CanonicalEqual(firstPin, secondPin))
                    {
                        return RawPreflightCollectionResult.Unavailable(
                            OperatorReason.PinGateFailed);
                    }
                }

                privacyDigestKey = _createPrivacyDigestKey();
                if (privacyDigestKey is null || privacyDigestKey.Length != 32)
                {
                    if (privacyDigestKey is not null)
                    {
                        CryptographicOperations.ZeroMemory(privacyDigestKey);
                        privacyDigestKey = null;
                    }
                    return RawPreflightCollectionResult.Unavailable(
                        OperatorReason.EvidenceGateFailed);
                }

                JsonElement rootStart = await RunSingleAsync(
                    opened,
                    PreflightProcessStep.RootAbsentStart,
                    expectedExitCode: 3,
                    ReadOnlyMemory<byte>.Empty,
                    ValidateRootAbsentPublic,
                    OperatorReason.EvidenceGateFailed,
                    cancellationToken).ConfigureAwait(false);

                JsonElement readinessFirst = await RunSingleAsync(
                    opened,
                    PreflightProcessStep.ReadinessFirst,
                    expectedExitCode: 0,
                    ReadOnlyMemory<byte>.Empty,
                    ValidateReadiness,
                    OperatorReason.ReadinessGateFailed,
                    cancellationToken).ConfigureAwait(false);
                JsonElement readinessSecond = await RunSingleAsync(
                    opened,
                    PreflightProcessStep.ReadinessSecond,
                    expectedExitCode: 0,
                    ReadOnlyMemory<byte>.Empty,
                    ValidateReadiness,
                    OperatorReason.ReadinessGateFailed,
                    cancellationToken).ConfigureAwait(false);
                RequireCanonicalEqual(
                    readinessFirst,
                    readinessSecond,
                    OperatorReason.ReadinessGateFailed);

                JsonElement baselineSnapshotFirst = await RunSingleAsync(
                    opened,
                    PreflightProcessStep.BaselineSnapshotFirst,
                    expectedExitCode: 0,
                    privacyDigestKey,
                    ValidateSnapshot,
                    OperatorReason.EvidenceGateFailed,
                    cancellationToken).ConfigureAwait(false);
                JsonElement baselineSnapshotSecond = await RunSingleAsync(
                    opened,
                    PreflightProcessStep.BaselineSnapshotSecond,
                    expectedExitCode: 0,
                    privacyDigestKey,
                    ValidateSnapshot,
                    OperatorReason.EvidenceGateFailed,
                    cancellationToken).ConfigureAwait(false);
                RequireCanonicalEqual(
                    baselineSnapshotFirst,
                    baselineSnapshotSecond,
                    OperatorReason.EvidenceGateFailed);

                JsonElement probeFirstPublic = await RunSingleAsync(
                    opened,
                    PreflightProcessStep.DiagnosticProbeFirst,
                    expectedExitCode: 4,
                    ReadOnlyMemory<byte>.Empty,
                    ValidateDiagnosticProbePublic,
                    OperatorReason.EvidenceGateFailed,
                    cancellationToken).ConfigureAwait(false);
                JsonElement probeFirst = WrapProcessEvidence(
                    "WVAC_PROTECTED_PREFLIGHT_DIAGNOSTIC_PROBE_V2",
                    probeFirstPublic,
                    4);
                JsonElement probeSecondPublic = await RunSingleAsync(
                    opened,
                    PreflightProcessStep.DiagnosticProbeSecond,
                    expectedExitCode: 4,
                    ReadOnlyMemory<byte>.Empty,
                    ValidateDiagnosticProbePublic,
                    OperatorReason.EvidenceGateFailed,
                    cancellationToken).ConfigureAwait(false);
                JsonElement probeSecond = WrapProcessEvidence(
                    "WVAC_PROTECTED_PREFLIGHT_DIAGNOSTIC_PROBE_V2",
                    probeSecondPublic,
                    4);
                RequireCanonicalEqual(probeFirst, probeSecond, OperatorReason.EvidenceGateFailed);

                JsonElement attestorPublic = await RunSingleAsync(
                    opened,
                    PreflightProcessStep.TargetAbsentAttestor,
                    expectedExitCode: 4,
                    ReadOnlyMemory<byte>.Empty,
                    ValidateTargetAbsentAttestorPublic,
                    OperatorReason.EvidenceGateFailed,
                    cancellationToken).ConfigureAwait(false);
                JsonElement targetAbsentAttestor = WrapProcessEvidence(
                    "WVAC_PROTECTED_PREFLIGHT_TARGET_ABSENT_ATTESTOR_V2",
                    attestorPublic,
                    4);

                JsonElement observerPreflight = await RunObserverAsync(
                    opened,
                    PreflightProcessStep.ObserverPreflight,
                    cancellationToken).ConfigureAwait(false);

                JsonElement ordinaryBefore = await RunSingleAsync(
                    opened,
                    PreflightProcessStep.OrdinarySnapshotBefore,
                    expectedExitCode: 0,
                    privacyDigestKey,
                    ValidateSnapshot,
                    OperatorReason.EvidenceGateFailed,
                    cancellationToken).ConfigureAwait(false);
                RequireCanonicalEqual(
                    ordinaryBefore,
                    baselineSnapshotFirst,
                    OperatorReason.EvidenceGateFailed);
                JsonElement ordinarySmoke = await RunSingleAsync(
                    opened,
                    PreflightProcessStep.OrdinaryAudioSmoke,
                    expectedExitCode: 0,
                    ReadOnlyMemory<byte>.Empty,
                    ValidateOrdinaryAudioSmokePublic,
                    OperatorReason.EvidenceGateFailed,
                    cancellationToken).ConfigureAwait(false);
                JsonElement ordinaryAfter = await RunSingleAsync(
                    opened,
                    PreflightProcessStep.OrdinarySnapshotAfter,
                    expectedExitCode: 0,
                    privacyDigestKey,
                    ValidateSnapshot,
                    OperatorReason.EvidenceGateFailed,
                    cancellationToken).ConfigureAwait(false);
                RequireCanonicalEqual(
                    ordinaryAfter,
                    baselineSnapshotFirst,
                    OperatorReason.EvidenceGateFailed);
                JsonElement ordinaryObserver = await RunObserverAsync(
                    opened,
                    PreflightProcessStep.OrdinaryObserver,
                    cancellationToken).ConfigureAwait(false);

                JsonElement liveSelftestPublic = await RunSingleAsync(
                    opened,
                    PreflightProcessStep.LiveAudioSelftest,
                    expectedExitCode: 0,
                    ReadOnlyMemory<byte>.Empty,
                    ValidateLiveAudioSelftestPublic,
                    OperatorReason.EvidenceGateFailed,
                    cancellationToken).ConfigureAwait(false);
                JsonElement liveSelftest = StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["processExitCode"] = 0,
                    ["publicResult"] = liveSelftestPublic,
                });

                JsonElement receiptsSelftestPublic = await RunSingleAsync(
                    opened,
                    PreflightProcessStep.ProtectedReceiptsSelftest,
                    expectedExitCode: 0,
                    ReadOnlyMemory<byte>.Empty,
                    ValidateProtectedReceiptsSelftestPublic,
                    OperatorReason.EvidenceGateFailed,
                    cancellationToken).ConfigureAwait(false);
                JsonElement receiptsSelftest = StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["processExitCode"] = 0,
                    ["publicResult"] = receiptsSelftestPublic,
                });

                JsonElement rootEnd = await RunSingleAsync(
                    opened,
                    PreflightProcessStep.RootAbsentEnd,
                    expectedExitCode: 3,
                    ReadOnlyMemory<byte>.Empty,
                    ValidateRootAbsentPublic,
                    OperatorReason.EvidenceGateFailed,
                    cancellationToken).ConfigureAwait(false);
                RequireCanonicalEqual(rootStart, rootEnd, OperatorReason.EvidenceGateFailed);

                JsonElement ordinaryEvidence = StrictJson.ToElement(
                    new Dictionary<string, object?>
                    {
                        ["schema"] = ManifestV2.OrdinaryAudioSmokeEvidenceSchema,
                        ["beforeSnapshot"] = ordinaryBefore,
                        ["beforeSnapshotExitCode"] = 0,
                        ["smokePublic"] = ordinarySmoke,
                        ["smokeExitCode"] = 0,
                        ["afterSnapshot"] = ordinaryAfter,
                        ["afterSnapshotExitCode"] = 0,
                        ["observer"] = ordinaryObserver,
                    });
                JsonElement validationRequest = StrictJson.ToElement(
                    new Dictionary<string, object?>
                    {
                        ["schema"] = "WVAC_PROTECTED_PREFLIGHT_VALIDATION_REQUEST_V2",
                        ["approvedPinSetSha256"] = expectedPinSetSha256,
                        ["preflightEvidence"] = new Dictionary<string, object?>
                        {
                            ["schema"] = ManifestV2.PreflightEvidenceSchema,
                            ["pinSamples"] = new[] { firstPin, secondPin },
                            ["readinessSamples"] = new[] { readinessFirst, readinessSecond },
                            ["audioSnapshots"] = new[]
                            {
                                baselineSnapshotFirst,
                                baselineSnapshotSecond,
                            },
                            ["diagnosticProbes"] = new[] { probeFirst, probeSecond },
                            ["targetAbsentAttestor"] = targetAbsentAttestor,
                            ["observerPreflight"] = observerPreflight,
                            ["ordinaryAudioSmokeEvidence"] = ordinaryEvidence,
                            ["sourceVerification"] = new Dictionary<string, object?>
                            {
                                ["schema"] =
                                    "WVAC_PROTECTED_PREFLIGHT_SOURCE_VERIFICATION_V2",
                                ["liveHarnessSelftest"] = liveSelftest,
                                ["protectedReceiptsSelftest"] = receiptsSelftest,
                            },
                            ["missingRootVerification"] = new Dictionary<string, object?>
                            {
                                ["schema"] = "WVAC_PROTECTED_PREFLIGHT_ROOT_ABSENT_V2",
                                ["publicResult"] = rootStart,
                                ["processExitCode"] = 3,
                            },
                            ["preInitializeRootAbsence"] = new Dictionary<string, object?>
                            {
                                ["schema"] = "WVAC_PROTECTED_PREFLIGHT_ROOT_ABSENCE_V2",
                                ["firstReadSucceeded"] = true,
                                ["firstExists"] = false,
                                ["secondReadSucceeded"] = true,
                                ["secondExists"] = false,
                            },
                        },
                    });

                try
                {
                    ManifestV2.ValidatedPreflightV2 validated =
                        ManifestV2.ValidatedPreflightV2.Parse(validationRequest);
                    if (!string.Equals(
                            validated.ApprovedPinSetSha256,
                            expectedPinSetSha256,
                            StringComparison.Ordinal))
                    {
                        throw new OperatorException(OperatorReason.PinGateFailed);
                    }
                }
                catch (ReceiptException)
                {
                    throw new OperatorException(OperatorReason.EvidenceGateFailed);
                }

                RawPreflightCollectionResult success = RawPreflightCollectionResult.Success(
                    validationRequest,
                    privacyDigestKey);
                privacyDigestKey = null;
                return success;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperatorException exception)
        {
            OperatorReason reason = exception.Reason == OperatorReason.InvalidRequest
                ? OperatorReason.EvidenceGateFailed
                : exception.Reason;
            return RawPreflightCollectionResult.Unavailable(reason);
        }
        catch
        {
            return RawPreflightCollectionResult.Unavailable(OperatorReason.InternalFailure);
        }
        finally
        {
            if (privacyDigestKey is not null)
            {
                CryptographicOperations.ZeroMemory(privacyDigestKey);
            }
        }
    }

    internal static async ValueTask<JsonElement> RunSingleAsync(
        IPreflightPinBoundProcessSession session,
        PreflightProcessStep step,
        int expectedExitCode,
        ReadOnlyMemory<byte> privacyDigestKey,
        Action<JsonElement> validate,
        OperatorReason invalidReason,
        CancellationToken cancellationToken)
    {
        using ProcessExecutionResult result = await session.RunAsync(
            step,
            privacyDigestKey,
            cancellationToken).ConfigureAwait(false);
        RequireCompletedProcess(result, expectedExitCode, invalidReason);
        JsonElement parsed = ParseSingleJsonLine(result.Stdout, invalidReason);
        try
        {
            validate(parsed);
            return parsed;
        }
        catch (OperatorException)
        {
            throw new OperatorException(invalidReason);
        }
        catch (ReceiptException)
        {
            throw new OperatorException(invalidReason);
        }
    }

    internal static async ValueTask<JsonElement> RunObserverAsync(
        IPreflightPinBoundProcessSession session,
        PreflightProcessStep step,
        CancellationToken cancellationToken)
    {
        using ProcessExecutionResult result = await session.RunAsync(
            step,
            ReadOnlyMemory<byte>.Empty,
            cancellationToken).ConfigureAwait(false);
        RequireCompletedProcess(result, expectedExitCode: 0, OperatorReason.EvidenceGateFailed);
        (JsonElement ready, JsonElement final) = ParseTwoJsonLines(
            result.Stdout,
            OperatorReason.EvidenceGateFailed);
        try
        {
            ObserverProcessValidation validated =
                ManifestV2.ValidateObserverCompletionEvidence(
                    ready,
                    final,
                    processExitCode: 0,
                    durationMilliseconds: 1_500,
                    Reason.InvalidRequest);
            return validated.Normalized;
        }
        catch (ReceiptException)
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
    }

    private static void RequireCompletedProcess(
        ProcessExecutionResult result,
        int expectedExitCode,
        OperatorReason invalidReason)
    {
        if (result.Status != ProcessExecutionStatus.Completed)
        {
            throw new OperatorException(result.Status switch
            {
                ProcessExecutionStatus.StartFailed => OperatorReason.ProcessStartFailed,
                ProcessExecutionStatus.TimedOut => OperatorReason.ProcessTimedOut,
                ProcessExecutionStatus.OutputLimitExceeded => OperatorReason.ProcessOutputLimit,
                _ => OperatorReason.ProcessRejected,
            });
        }

        string stdoutSha256 = StrictJson.Sha256Hex(result.Stdout);
        if (result.ExitCode != expectedExitCode ||
            result.Stdout.Length == 0 ||
            result.StdoutBytes != result.Stdout.LongLength ||
            !string.Equals(result.StdoutSha256, stdoutSha256, StringComparison.Ordinal) ||
            result.StderrBytes != 0 ||
            !string.Equals(result.StderrSha256, EmptySha256, StringComparison.Ordinal) ||
            result.ProcessMayBeAlive ||
            result.ExitDrainUncertain ||
            !result.ProcessMayHaveRun)
        {
            throw new OperatorException(invalidReason);
        }
    }

    private static JsonElement ParseSingleJsonLine(byte[] stdout, OperatorReason invalidReason)
    {
        (int firstLength, int secondOffset, int secondLength) = RequireJsonLines(
            stdout,
            expectedLines: 1,
            invalidReason);
        _ = secondOffset;
        _ = secondLength;
        return ParseJsonSlice(stdout, 0, firstLength, invalidReason);
    }

    private static (JsonElement First, JsonElement Second) ParseTwoJsonLines(
        byte[] stdout,
        OperatorReason invalidReason)
    {
        (int firstLength, int secondOffset, int secondLength) = RequireJsonLines(
            stdout,
            expectedLines: 2,
            invalidReason);
        return (
            ParseJsonSlice(stdout, 0, firstLength, invalidReason),
            ParseJsonSlice(stdout, secondOffset, secondLength, invalidReason));
    }

    private static (int FirstLength, int SecondOffset, int SecondLength) RequireJsonLines(
        byte[] stdout,
        int expectedLines,
        OperatorReason invalidReason)
    {
        if (stdout.Length < 3 || stdout[^1] != (byte)'\n')
        {
            throw new OperatorException(invalidReason);
        }

        List<(int Offset, int Length)> lines = [];
        int offset = 0;
        for (int index = 0; index < stdout.Length; index++)
        {
            if (stdout[index] != (byte)'\n')
            {
                continue;
            }
            int length = index - offset;
            if (length > 0 && stdout[index - 1] == (byte)'\r')
            {
                length--;
            }
            if (length <= 0 ||
                stdout.AsSpan(offset, length).IndexOfAny((byte)'\r', (byte)'\n') >= 0)
            {
                throw new OperatorException(invalidReason);
            }
            lines.Add((offset, length));
            offset = index + 1;
        }

        if (offset != stdout.Length || lines.Count != expectedLines)
        {
            throw new OperatorException(invalidReason);
        }
        return expectedLines == 1
            ? (lines[0].Length, 0, 0)
            : (lines[0].Length, lines[1].Offset, lines[1].Length);
    }

    private static JsonElement ParseJsonSlice(
        byte[] stdout,
        int offset,
        int length,
        OperatorReason invalidReason)
    {
        byte[] line = stdout.AsSpan(offset, length).ToArray();
        try
        {
            using JsonDocument document = StrictJson.Parse(line);
            return document.RootElement.Clone();
        }
        catch (OperatorException)
        {
            throw new OperatorException(invalidReason);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(line);
        }
    }

    internal static JsonElement ParsePinSample(byte[] bytes, string expectedPinSetSha256)
    {
        JsonElement pin = ParseSingleJsonLine(bytes, OperatorReason.PinGateFailed);
        try
        {
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                pin,
                "schema",
                "mutatesSystem",
                "sourceCommit",
                "sourceTree",
                "observerSourceCommit",
                "observerSourceTree",
                "packageSha256",
                "toolPins",
                "pinSetSha256");
            StrictJson.RequireLiteral(value["schema"], ManifestV2.PinSetSchema);
            if (StrictJson.RequireBoolean(value["mutatesSystem"]) ||
                !ContractPatterns.IsGitObject(StrictJson.RequireString(value["sourceCommit"], 40)) ||
                !ContractPatterns.IsGitObject(StrictJson.RequireString(value["sourceTree"], 40)) ||
                !ContractPatterns.IsGitObject(
                    StrictJson.RequireString(value["observerSourceCommit"], 40)) ||
                !ContractPatterns.IsGitObject(
                    StrictJson.RequireString(value["observerSourceTree"], 40)) ||
                !string.Equals(
                    StrictJson.RequireSha256(value["pinSetSha256"]),
                    expectedPinSetSha256,
                    StringComparison.Ordinal))
            {
                throw new OperatorException(OperatorReason.PinGateFailed);
            }
            ValidateHashMap(value["packageSha256"], ContractConstants.PackageNames);
            ValidateHashMap(value["toolPins"], ContractConstants.ToolPinNames);
            return pin;
        }
        catch (OperatorException)
        {
            throw new OperatorException(OperatorReason.PinGateFailed);
        }
    }

    private static void ValidateHashMap(JsonElement element, string[] exactNames)
    {
        Dictionary<string, JsonElement> values = StrictJson.RequireObject(element, exactNames);
        foreach (JsonElement value in values.Values)
        {
            _ = StrictJson.RequireSha256(value);
        }
    }

    internal static void ValidateReadiness(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(element, ReadinessNames);
        StrictJson.RequireLiteral(value["code"], "WVAC_READINESS_V1");
        foreach (string name in new[]
        {
            "platformReady", "administrator", "devgenReady", "inf2catReady",
            "signtoolReady", "pnputilPresent", "toolsReady", "packagePresent",
            "packageMatchesX64Build", "legacyTestCertificateFamilyReadSucceeded",
            "secureBootReadSucceeded", "secureBoot", "hvciReadSucceeded", "hvciConfigured",
            "hvciRunning", "codeIntegrityRuntimeReadSucceeded", "codeIntegrityRuntimeEnabled",
            "hvciKmciRuntimeEnabled", "hvciKmciStrictModeEnabled", "bitLockerReadSucceeded",
            "bitLockerRecoveryPasswordProtectorReadSucceeded", "bcdReadSucceeded",
            "cbsPendingRebootReadSucceeded", "windowsUpdatePendingRebootReadSucceeded",
            "pendingFileRenameReadSucceeded", "pendingRebootReadSucceeded",
        })
        {
            if (!StrictJson.RequireBoolean(value[name]))
            {
                throw new OperatorException(OperatorReason.ReadinessGateFailed);
            }
        }
        foreach (string name in new[]
        {
            "targetServiceKeyPresent", "targetLegacyDriverBinaryPresent",
            "targetCertificateSelectorKnown", "testSigningRuntimeEnabled",
            "hvciKmciAuditModeEnabled", "bcdTestSigningElementPresent",
            "bcdNoIntegrityChecksElementPresent", "cbsPendingReboot",
            "windowsUpdatePendingReboot", "pendingFileRenameMentionsTarget", "pendingReboot",
            "mutatesSystem",
        })
        {
            if (StrictJson.RequireBoolean(value[name]))
            {
                throw new OperatorException(OperatorReason.ReadinessGateFailed);
            }
        }
        if (StrictJson.RequireString(value["manualSigningPrechecksStatus"], 64) !=
                "not_executed_missing_certificate_selector" ||
            StrictJson.RequireString(value["installReadinessStatus"], 32) !=
                "not_executed")
        {
            throw new OperatorException(OperatorReason.ReadinessGateFailed);
        }
        foreach (string name in new[]
        {
            "targetDeviceCount", "targetDriverPackageCount", "targetServiceCount",
            "targetDriverStoreFolderCount", "legacyTestCertificateStoreEntryCount",
            "legacyTestCertificateUniquePublicCount", "legacyTestCertificatePrivateKeyCount",
            "pendingFileRenameOperationCount",
        })
        {
            if (StrictJson.RequireInteger(value[name], 0, 16) != 0)
            {
                throw new OperatorException(OperatorReason.ReadinessGateFailed);
            }
        }
        if (value["targetCertificateCount"].ValueKind != JsonValueKind.Null ||
            value["targetCertificatePrivateKeyCount"].ValueKind != JsonValueKind.Null ||
            value["bcdTestSigningValue"].ValueKind != JsonValueKind.Null ||
            value["bcdNoIntegrityChecksValue"].ValueKind != JsonValueKind.Null ||
            StrictJson.RequireInteger(value["virtualizationBasedSecurityStatus"], 0, 2) != 2 ||
            StrictJson.RequireInteger(value["kernelCodeIntegrityPolicyStatus"], 0, 2) != 2 ||
            StrictJson.RequireInteger(value["userModeCodeIntegrityPolicyStatus"], 0, 2) != 0 ||
            StrictJson.RequireString(value["bitLockerProtection"], 3) != "On" ||
            StrictJson.RequireString(value["bitLockerVolumeStatus"], 32) != "FullyEncrypted" ||
            StrictJson.RequireString(value["bitLockerLockStatus"], 16) != "Unlocked" ||
            StrictJson.RequireInteger(value["bitLockerEncryptionPercentage"], 0, 100) != 100 ||
            StrictJson.RequireInteger(
                value["bitLockerRecoveryPasswordProtectorCount"], 1, 16) < 1)
        {
            throw new OperatorException(OperatorReason.ReadinessGateFailed);
        }
    }

    internal static void ValidateSnapshot(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element, "status", "defaults_unchanged", "details");
        Dictionary<string, JsonElement> details = StrictJson.RequireObject(
            value["details"], "defaultDigest", "audioInventoryDigest", "counts");
        StrictJson.RequireLiteral(value["status"], "snapshot_digest");
        if (!StrictJson.RequireBoolean(value["defaults_unchanged"]))
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        RequireWireSha256(details["defaultDigest"]);
        RequireWireSha256(details["audioInventoryDigest"]);
        ValidateCountVector(details["counts"]);
    }

    private static void ValidateCountVector(JsonElement element)
    {
        Dictionary<string, JsonElement> flows = StrictJson.RequireObject(element, "Render", "Capture");
        foreach (JsonElement flow in flows.Values)
        {
            Dictionary<string, JsonElement> counts = StrictJson.RequireObject(
                flow, "Active", "Disabled", "NotPresent", "Unplugged", "Total");
            int sum = new[] { "Active", "Disabled", "NotPresent", "Unplugged" }
                .Sum(name => StrictJson.RequireInteger(counts[name], 0, 4_096));
            if (StrictJson.RequireInteger(counts["Total"], 0, 4_096) != sum)
            {
                throw new OperatorException(OperatorReason.EvidenceGateFailed);
            }
        }
    }

    internal static void ValidateDiagnosticProbePublic(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element, "status", "defaults_unchanged", "details");
        StrictJson.RequireLiteral(value["status"], "diagnostic_endpoint_contract_failure");
        if (!StrictJson.RequireBoolean(value["defaults_unchanged"]))
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        Dictionary<string, JsonElement> details = StrictJson.RequireObject(
            value["details"], "endpoint_contract", "exact_names", "exact_flows",
            "format_supported", "volume_ready", "duplicate_free", "visibility");
        foreach (string name in new[]
        {
            "endpoint_contract", "exact_names", "exact_flows", "format_supported", "volume_ready",
        })
        {
            if (StrictJson.RequireBoolean(details[name]))
            {
                throw new OperatorException(OperatorReason.EvidenceGateFailed);
            }
        }
        if (!StrictJson.RequireBoolean(details["duplicate_free"]))
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        ValidateAbsentVisibility(details["visibility"]);
    }

    private static void ValidateAbsentVisibility(JsonElement element)
    {
        Dictionary<string, JsonElement> visibility = StrictJson.RequireObject(
            element,
            "candidate_count", "active_count", "disabled_count", "not_present_count",
            "unplugged_count", "exact_device_description_count",
            "exact_interface_friendly_name_count", "exact_friendly_name_count",
            "composite_friendly_name_count", "flow_match_count", "enumerated_endpoints", "roles");
        foreach (string name in visibility.Keys.Where(
                     static name => name is not "enumerated_endpoints" and not "roles"))
        {
            if (StrictJson.RequireInteger(visibility[name], 0, 64) != 0)
            {
                throw new OperatorException(OperatorReason.EvidenceGateFailed);
            }
        }
        Dictionary<string, JsonElement> flows = StrictJson.RequireObject(
            visibility["enumerated_endpoints"], "render", "capture");
        foreach (JsonElement flow in flows.Values)
        {
            Dictionary<string, JsonElement> counts = StrictJson.RequireObject(
                flow, "total_count", "active_count", "disabled_count", "not_present_count",
                "unplugged_count");
            int sum = new[] { "active_count", "disabled_count", "not_present_count", "unplugged_count" }
                .Sum(name => StrictJson.RequireInteger(counts[name], 0, 4_096));
            if (StrictJson.RequireInteger(counts["total_count"], 0, 4_096) != sum)
            {
                throw new OperatorException(OperatorReason.EvidenceGateFailed);
            }
        }
        Dictionary<string, JsonElement> roles = StrictJson.RequireObject(
            visibility["roles"], "cable_a_playback", "cable_a_recording",
            "cable_b_playback", "cable_b_recording");
        foreach (JsonElement roleElement in roles.Values)
        {
            Dictionary<string, JsonElement> role = StrictJson.RequireObject(
                roleElement,
                "candidate_count", "classification", "exact_identity_count",
                "exact_friendly_name_only_count", "composite_friendly_name_only_count",
                "active_count", "disabled_count", "not_present_count", "unplugged_count",
                "flow_match_count");
            StrictJson.RequireLiteral(role["classification"], "absent");
            foreach ((string name, JsonElement count) in role.Where(
                         static pair => pair.Key != "classification"))
            {
                _ = name;
                if (StrictJson.RequireInteger(count, 0, 16) != 0)
                {
                    throw new OperatorException(OperatorReason.EvidenceGateFailed);
                }
            }
        }
    }

    private static void ValidateTargetAbsentAttestorPublic(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element, "status", "defaults_unchanged", "details");
        StrictJson.RequireLiteral(value["status"], "endpoint_attestation_failure");
        if (!StrictJson.RequireBoolean(value["defaults_unchanged"]))
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        Dictionary<string, JsonElement> details = StrictJson.RequireObject(
            value["details"],
            "schema", "attested", "root_contract_matched", "target_endpoint_count",
            "active_target_endpoint_count", "container_binding_matched",
            "runtime_topology_contract_matched", "policy_format_volume_matched",
            "identity_stable", "evidence_hmac_sha256", "failure_reason");
        StrictJson.RequireLiteral(details["schema"], "WVAC_ENDPOINT_ATTESTATION_V1");
        StrictJson.RequireLiteral(details["failure_reason"], "root_not_found");
        foreach (string name in new[]
        {
            "attested", "root_contract_matched", "container_binding_matched",
            "runtime_topology_contract_matched", "policy_format_volume_matched", "identity_stable",
        })
        {
            if (StrictJson.RequireBoolean(details[name]))
            {
                throw new OperatorException(OperatorReason.EvidenceGateFailed);
            }
        }
        if (StrictJson.RequireInteger(details["target_endpoint_count"], 0, 64) != 0 ||
            StrictJson.RequireInteger(details["active_target_endpoint_count"], 0, 64) != 0)
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
        RequireWireSha256(details["evidence_hmac_sha256"]);
    }

    internal static void ValidateOrdinaryAudioSmokePublic(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schema", "status", "failure", "target_endpoint_count",
            "default_render_present", "default_capture_present", "render_client_initialized",
            "capture_client_initialized", "render_started", "capture_started",
            "rendered_frames", "captured_frames", "defaults_unchanged");
        StrictJson.RequireLiteral(value["schema"], "WVAC_ORDINARY_AUDIO_SMOKE_V1");
        StrictJson.RequireLiteral(value["status"], "ordinary_audio_smoke_pass");
        StrictJson.RequireLiteral(value["failure"], "none");
        if (StrictJson.RequireInteger(value["target_endpoint_count"], 0, 16) != 0 ||
            !StrictJson.RequireBoolean(value["default_render_present"]) ||
            !StrictJson.RequireBoolean(value["default_capture_present"]) ||
            !StrictJson.RequireBoolean(value["render_client_initialized"]) ||
            !StrictJson.RequireBoolean(value["capture_client_initialized"]) ||
            StrictJson.RequireBoolean(value["render_started"]) ||
            StrictJson.RequireBoolean(value["capture_started"]) ||
            StrictJson.RequireInteger(value["rendered_frames"], 0, int.MaxValue) != 0 ||
            StrictJson.RequireInteger(value["captured_frames"], 0, int.MaxValue) != 0 ||
            !StrictJson.RequireBoolean(value["defaults_unchanged"]))
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
    }

    private static void ValidateLiveAudioSelftestPublic(JsonElement element)
    {
        JsonElement wrapper = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["processExitCode"] = 0,
            ["publicResult"] = element,
        });
        _ = ManifestV2.ValidateLiveHarnessSelftestEvidence(wrapper, Reason.InvalidRequest);
    }

    private static void ValidateProtectedReceiptsSelftestPublic(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "code", "operation", "ok", "forward_allowed", "restoration_required", "state",
            "reason", "receipt_store_mutated", "system_mutated");
        StrictJson.RequireLiteral(value["code"], ContractConstants.PublicCode);
        StrictJson.RequireLiteral(value["operation"], "selftest");
        StrictJson.RequireLiteral(value["state"], "selftest_pass");
        StrictJson.RequireLiteral(value["reason"], "selftest_pass");
        if (!StrictJson.RequireBoolean(value["ok"]) ||
            StrictJson.RequireBoolean(value["forward_allowed"]) ||
            StrictJson.RequireBoolean(value["restoration_required"]) ||
            StrictJson.RequireBoolean(value["receipt_store_mutated"]) ||
            StrictJson.RequireBoolean(value["system_mutated"]))
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
    }

    internal static void ValidateRootAbsentPublic(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "code", "operation", "ok", "forward_allowed", "restoration_required", "state",
            "reason", "receipt_store_mutated", "system_mutated");
        StrictJson.RequireLiteral(value["code"], ContractConstants.PublicCode);
        StrictJson.RequireLiteral(value["operation"], "root-absent");
        StrictJson.RequireLiteral(value["state"], "not_found");
        StrictJson.RequireLiteral(value["reason"], "run_not_found");
        if (StrictJson.RequireBoolean(value["ok"]) ||
            StrictJson.RequireBoolean(value["forward_allowed"]) ||
            StrictJson.RequireBoolean(value["restoration_required"]) ||
            StrictJson.RequireBoolean(value["receipt_store_mutated"]) ||
            StrictJson.RequireBoolean(value["system_mutated"]))
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
    }

    private static JsonElement WrapProcessEvidence(
        string schema,
        JsonElement publicResult,
        int processExitCode) => StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = schema,
            ["publicResult"] = publicResult,
            ["processExitCode"] = processExitCode,
        });

    private static void RequireWireSha256(JsonElement element)
    {
        string value = StrictJson.RequireString(element, 64);
        if (value.Length != 64 || value.Any(
                static character => !char.IsAsciiHexDigit(character)))
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }
    }

    internal static void RequireCanonicalEqual(
        JsonElement first,
        JsonElement second,
        OperatorReason reason)
    {
        if (!CanonicalEqual(first, second))
        {
            throw new OperatorException(reason);
        }
    }

    internal static bool CanonicalEqual(JsonElement first, JsonElement second)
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
