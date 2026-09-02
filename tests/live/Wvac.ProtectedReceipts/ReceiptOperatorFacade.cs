using System.Security.Cryptography;
using System.Text.Json;

namespace Wvac.ProtectedReceipts;

internal sealed record RecoveryMutationSnapshot(
    string ForwardId,
    string InverseId,
    bool Active,
    bool SelectorPresent,
    string? SelectorSha256,
    bool RollbackAttempted,
    bool RollbackAttemptPending);

internal sealed record RecoverySnapshot(
    string RunId,
    string Phase,
    bool ForwardAllowed,
    bool RestorationRequired,
    bool Aborted,
    bool FailureRecorded,
    bool FinalRestorationRecorded,
    bool ReceiptIndexRecorded,
    bool Sealed,
    bool SealPassed,
    int TrialIndex,
    int TrialStep,
    bool DigestKeyAssetPresent,
    string DigestKeyAssetState,
    bool EndpointSelectorAssetPresent,
    string? EndpointSelectorAssetSha256,
    string? JournalEndpointSelectorSha256,
    string SignedPackageAssetState,
    string? RequiredSecurityReadback,
    string? PendingRollbackInverse,
    IReadOnlyList<string> RequiredSecurityReadbacks,
    IReadOnlyList<string> PendingRollbackAttempts,
    bool InstallWindowStarted,
    bool InstallWindowCompleted,
    string ApprovedPinSetSha256,
    string ProofPlanSha256,
    string PreflightEvidenceSha256,
    string BaselineSha256,
    string InitialResidueSha256,
    IReadOnlyList<string> ActiveMutationIds,
    IReadOnlyList<string> FixedRollbackOrder,
    IReadOnlyList<string> PendingRollbackOrder,
    IReadOnlyList<RecoveryMutationSnapshot> Mutations,
    string? TestSigningOnReadbackSha256,
    string? InstallObserverRunSetId)
{
    public override string ToString() => nameof(RecoverySnapshot);
}

internal sealed record ConsumedGrantInitializationBindingV4(
    string GrantId,
    string RunId,
    string TargetScopeSha256,
    string GrantBindingSha256,
    string ClaimSha256,
    string TrustRootId,
    string VerificationKeyIdSha256,
    int TrustRevision,
    string TrustDocumentSha256,
    string SourceCommit,
    string SourceTree,
    string ObserverSourceCommit,
    string ObserverSourceTree,
    string PinSetSha256,
    string PreapprovalEvidenceSha256,
    string ProofOperationsSha256)
{
    public override string ToString() => nameof(ConsumedGrantInitializationBindingV4);
}

internal sealed record InstallWindowStartEvidenceV2(
    string ObserverRunSetId,
    JsonElement ReadyPublic,
    JsonElement SnapshotFirst,
    int SnapshotFirstExitCode,
    JsonElement SnapshotSecond,
    int SnapshotSecondExitCode);

internal sealed record PostInstallProbeEvidenceV2(
    JsonElement SnapshotResult,
    int SnapshotExitCode,
    JsonElement AttestationResult,
    int AttestationExitCode);

internal sealed record InstallWindowCompleteEvidenceV2(
    JsonElement ReadyPublic,
    JsonElement FinalPublic,
    int ProcessExitCode,
    JsonElement SnapshotFirst,
    int SnapshotFirstExitCode,
    JsonElement SnapshotSecond,
    int SnapshotSecondExitCode,
    JsonElement DiagnosticProbeFirst,
    int DiagnosticProbeFirstExitCode,
    JsonElement DiagnosticProbeSecond,
    int DiagnosticProbeSecondExitCode,
    JsonElement AnalyzerSelftest);

internal sealed record TrialObserverReadyEvidenceV2(
    string ObserverRunSetId,
    JsonElement ReadyPublic);

internal sealed record TrialVerifyEvidenceV2(
    JsonElement PublicResult,
    int ProcessExitCode);

internal sealed record TrialObserverCompleteEvidenceV2(
    string ObserverRunSetId,
    JsonElement ReadyPublic,
    JsonElement FinalPublic,
    int ProcessExitCode);

internal sealed record EndpointSelectorAsset(
    string RunId,
    string DeviceInstanceId,
    string PublishedInf)
{
    internal JsonElement ToJsonElement() => StrictJson.ToElement(new Dictionary<string, object?>
    {
        ["schema"] = ContractConstants.EndpointSelectorSchema,
        ["runId"] = RunId,
        ["deviceInstanceId"] = DeviceInstanceId,
        ["publishedInf"] = PublishedInf,
    });

    public override string ToString() => nameof(EndpointSelectorAsset);
}

internal sealed record InstalledDriverPackageReadbackV2(
    string DeviceInstanceId,
    string PublishedInf,
    string Provider,
    string OriginalInf,
    string InstalledInfSha256)
{
    public override string ToString() => nameof(InstalledDriverPackageReadbackV2);
}

internal sealed class PartialCertificateRealizationV2
{
    internal PartialCertificateRealizationV2(
        bool keyPresent,
        bool myStorePresent,
        bool rootStorePresent,
        bool trustedPublisherStorePresent,
        string? thumbprint,
        string? publicDerSha256)
    {
        KeyPresent = keyPresent;
        MyStorePresent = myStorePresent;
        RootStorePresent = rootStorePresent;
        TrustedPublisherStorePresent = trustedPublisherStorePresent;
        Thumbprint = thumbprint;
        PublicDerSha256 = publicDerSha256;
    }

    internal bool KeyPresent { get; }

    internal bool MyStorePresent { get; }

    internal bool RootStorePresent { get; }

    internal bool TrustedPublisherStorePresent { get; }

    internal string? Thumbprint { get; }

    internal string? PublicDerSha256 { get; }

    public override string ToString() => nameof(PartialCertificateRealizationV2);
}

internal enum PartialSignedPackageStateV2
{
    Absent,
    Staging,
    Present,
}

internal sealed class PartialSignedPackageRealizationV2
{
    internal PartialSignedPackageRealizationV2(
        PartialSignedPackageStateV2 state,
        string? infSha256,
        string? sysSha256,
        string? catSha256)
    {
        State = state;
        InfSha256 = infSha256;
        SysSha256 = sysSha256;
        CatSha256 = catSha256;
    }

    internal PartialSignedPackageStateV2 State { get; }

    internal string? InfSha256 { get; }

    internal string? SysSha256 { get; }

    internal string? CatSha256 { get; }

    public override string ToString() => nameof(PartialSignedPackageRealizationV2);
}

internal sealed class SignedPackageAsset : IDisposable
{
    private byte[]? _inf;
    private byte[]? _sys;
    private byte[]? _cat;

    internal SignedPackageAsset(byte[] inf, byte[] sys, byte[] cat)
    {
        _inf = inf;
        _sys = sys;
        _cat = cat;
        InfSha256 = StrictJson.Sha256Hex(inf);
        SysSha256 = StrictJson.Sha256Hex(sys);
        CatSha256 = StrictJson.Sha256Hex(cat);
    }

    internal string InfSha256 { get; }

    internal string SysSha256 { get; }

    internal string CatSha256 { get; }

    internal byte[] CloneInf() => CloneRequired(_inf);

    internal byte[] CloneSys() => CloneRequired(_sys);

    internal byte[] CloneCat() => CloneRequired(_cat);

    public void Dispose()
    {
        ZeroAndClear(ref _inf);
        ZeroAndClear(ref _sys);
        ZeroAndClear(ref _cat);
    }

    public override string ToString() => nameof(SignedPackageAsset);

    private static byte[] CloneRequired(byte[]? value) =>
        value?.ToArray() ?? throw new ObjectDisposedException(nameof(SignedPackageAsset));

    private static void ZeroAndClear(ref byte[]? value)
    {
        if (value is not null)
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(value);
            value = null;
        }
    }
}

/// <summary>
/// Owns the receipt root and active-run locks while fixed external signing tools
/// operate on the one-time run-owned in-place package. Paths are fixed by ReceiptStore;
/// no caller-provided path or file name reaches this object.
/// </summary>
internal sealed class ProtectedPackageWorkspaceLease : IDisposable
{
    private readonly object _sync = new();
    private readonly string _infPath;
    private readonly string _sysPath;
    private readonly string _catPath;
    private FileStream? _rootLock;
    private FileStream? _runLock;
    private readonly object _authority;
    private readonly string _runPath;
    private byte[]? _canonicalInf;
    private Func<byte[], SignedPackageAsset>? _inspectCandidate;

    internal ProtectedPackageWorkspaceLease(
        string infPath,
        string sysPath,
        string catPath,
        FileStream rootLock,
        FileStream runLock,
        object authority,
        string runPath,
        byte[] canonicalInf,
        Func<byte[], SignedPackageAsset> inspectCandidate)
    {
        _infPath = infPath;
        _sysPath = sysPath;
        _catPath = catPath;
        _rootLock = rootLock;
        _runLock = runLock;
        _authority = authority;
        _runPath = runPath;
        _canonicalInf = canonicalInf;
        _inspectCandidate = inspectCandidate;
    }

    internal string InfPath => FixedPath(_infPath);

    internal string SysPath => FixedPath(_sysPath);

    internal string CatPath => FixedPath(_catPath);

    internal SignedPackageAsset InspectCandidate()
    {
        lock (_sync)
        {
            byte[] canonicalInf = _canonicalInf ??
                throw new ObjectDisposedException(nameof(ProtectedPackageWorkspaceLease));
            Func<byte[], SignedPackageAsset> inspect = _inspectCandidate ??
                throw new ObjectDisposedException(nameof(ProtectedPackageWorkspaceLease));
            return inspect(canonicalInf);
        }
    }

    internal T CommitWithOwner<T>(
        object authority,
        string runPath,
        Func<string, string, string, FileStream, FileStream, T> commit)
    {
        ArgumentNullException.ThrowIfNull(commit);
        lock (_sync)
        {
            if (!ReferenceEquals(_authority, authority) ||
                !string.Equals(_runPath, runPath, StringComparison.Ordinal) ||
                _rootLock is null || _runLock is null || _canonicalInf is null)
            {
                throw new ReceiptException(Reason.InvalidRequest);
            }

            T result = commit(_infPath, _sysPath, _catPath, _rootLock, _runLock);
            _rootLock = null;
            _runLock = null;
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(_canonicalInf);
            _canonicalInf = null;
            _inspectCandidate = null;
            return result;
        }
    }

    public void Dispose()
    {
        FileStream? runLock;
        FileStream? rootLock;
        byte[]? canonicalInf;
        lock (_sync)
        {
            runLock = _runLock;
            rootLock = _rootLock;
            canonicalInf = _canonicalInf;
            _runLock = null;
            _rootLock = null;
            _canonicalInf = null;
            _inspectCandidate = null;
        }

        if (canonicalInf is not null)
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(canonicalInf);
        }
        try
        {
            runLock?.Dispose();
        }
        finally
        {
            rootLock?.Dispose();
        }
    }

    public override string ToString() => nameof(ProtectedPackageWorkspaceLease);

    private string FixedPath(string path)
    {
        lock (_sync)
        {
            if (_rootLock is null || _runLock is null || _canonicalInf is null)
            {
                throw new ObjectDisposedException(nameof(ProtectedPackageWorkspaceLease));
            }
            return path;
        }
    }
}

/// <summary>
/// Holds read-only, deny-write/delete handles for the exact run-owned package
/// and the receipt root/run locks through a later fixed install/readback window.
/// </summary>
internal sealed class ProtectedSignedPackageLease : IDisposable
{
    private readonly object _sync = new();
    private readonly string _infPath;
    private readonly string _sysPath;
    private readonly string _catPath;
    private FileStream? _inf;
    private FileStream? _sys;
    private FileStream? _cat;
    private FileStream? _rootLock;
    private FileStream? _runLock;
    private readonly object _authority;
    private readonly string _runPath;

    internal ProtectedSignedPackageLease(
        string infPath,
        string sysPath,
        string catPath,
        FileStream inf,
        FileStream sys,
        FileStream cat,
        FileStream rootLock,
        FileStream runLock,
        object authority,
        string runPath,
        string infSha256,
        string sysSha256,
        string catSha256)
    {
        _infPath = infPath;
        _sysPath = sysPath;
        _catPath = catPath;
        _inf = inf;
        _sys = sys;
        _cat = cat;
        _rootLock = rootLock;
        _runLock = runLock;
        _authority = authority;
        _runPath = runPath;
        InfSha256 = infSha256;
        SysSha256 = sysSha256;
        CatSha256 = catSha256;
    }

    internal string InfPath => FixedPath(_infPath);

    internal string SysPath => FixedPath(_sysPath);

    internal string CatPath => FixedPath(_catPath);

    internal string InfSha256 { get; }

    internal string SysSha256 { get; }

    internal string CatSha256 { get; }

    internal T RecordInstalledDriverPackageWithOwner<T>(
        object authority,
        Func<string, string, string, string, T> record)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_sync)
        {
            if (!ReferenceEquals(_authority, authority) ||
                _inf is null || _sys is null || _cat is null ||
                _rootLock is null || _runLock is null)
            {
                throw new ReceiptException(Reason.InvalidRequest);
            }

            if (!ConfirmCurrentLocked())
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }

            try
            {
                T result = record(_runPath, InfSha256, SysSha256, CatSha256);
                if (!ConfirmCurrentLocked())
                {
                    throw new ReceiptException(
                        Reason.StorageFailure,
                        receiptStoreMutated: true);
                }
                return result;
            }
            catch
            {
                if (!ConfirmCurrentLocked())
                {
                    throw new ReceiptException(
                        Reason.StorageFailure,
                        receiptStoreMutated: true);
                }
                throw;
            }
        }
    }

    public void Dispose()
    {
        FileStream? inf;
        FileStream? sys;
        FileStream? cat;
        FileStream? runLock;
        FileStream? rootLock;
        lock (_sync)
        {
            inf = _inf;
            sys = _sys;
            cat = _cat;
            runLock = _runLock;
            rootLock = _rootLock;
            _inf = null;
            _sys = null;
            _cat = null;
            _runLock = null;
            _rootLock = null;
        }

        try
        {
            try
            {
                inf?.Dispose();
            }
            finally
            {
                try
                {
                    sys?.Dispose();
                }
                finally
                {
                    cat?.Dispose();
                }
            }
        }
        finally
        {
            try
            {
                runLock?.Dispose();
            }
            finally
            {
                rootLock?.Dispose();
            }
        }
    }

    public override string ToString() => nameof(ProtectedSignedPackageLease);

    private string FixedPath(string path)
    {
        lock (_sync)
        {
            if (_inf is null || _sys is null || _cat is null ||
                _rootLock is null || _runLock is null)
            {
                throw new ObjectDisposedException(nameof(ProtectedSignedPackageLease));
            }
            return path;
        }
    }

    private bool ConfirmCurrentLocked()
    {
        try
        {
            return _inf is not null && _sys is not null && _cat is not null &&
                string.Equals(HashHeld(_inf), InfSha256, StringComparison.Ordinal) &&
                string.Equals(HashHeld(_sys), SysSha256, StringComparison.Ordinal) &&
                string.Equals(HashHeld(_cat), CatSha256, StringComparison.Ordinal);
        }
        catch
        {
            return false;
        }
    }

    private static string HashHeld(FileStream stream)
    {
        long length = stream.Length;
        if (length <= 0)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        stream.Position = 0;
        byte[] digest = System.Security.Cryptography.SHA256.HashData(stream);
        try
        {
            if (stream.Position != length || stream.Length != length)
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            return Convert.ToHexString(digest).ToLowerInvariant();
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(digest);
            stream.Position = 0;
        }
    }
}

internal sealed record PrivacySafeFinalEvidence(
    string Schema,
    bool ProofComplete,
    bool RestorationVerified,
    bool ReceiptIndexVerified,
    bool Sealed,
    bool SealPassed,
    string ApprovedPinSetSha256,
    string ProofPlanSha256,
    string ManifestSha256,
    string JournalHeadSha256,
    string ReceiptIndexRecordSha256,
    string FinalRestorationRecordSha256,
    string SealRecordSha256,
    int RecordCount,
    int TrialCount,
    string FinalEvidenceSha256)
{
    internal const string EvidenceSchema = "WVAC_PRIVACY_SAFE_FINAL_EVIDENCE_V2";

    internal JsonElement CloneJsonElement() => FinalEvidenceCodec.ToJsonElement(this);

    public override string ToString() => nameof(PrivacySafeFinalEvidence);
}

internal static class FinalEvidenceCodec
{
    private const string EvidenceDomain = "WVAC_PRIVACY_SAFE_FINAL_EVIDENCE_V2";

    internal static PrivacySafeFinalEvidence Create(
        bool proofComplete,
        bool restorationVerified,
        bool receiptIndexVerified,
        bool sealedState,
        bool sealPassed,
        string approvedPinSetSha256,
        string proofPlanSha256,
        string manifestSha256,
        string journalHeadSha256,
        string receiptIndexRecordSha256,
        string finalRestorationRecordSha256,
        string sealRecordSha256,
        int recordCount,
        int trialCount)
    {
        JsonElement unsigned = UnsignedElement(
            proofComplete,
            restorationVerified,
            receiptIndexVerified,
            sealedState,
            sealPassed,
            approvedPinSetSha256,
            proofPlanSha256,
            manifestSha256,
            journalHeadSha256,
            receiptIndexRecordSha256,
            finalRestorationRecordSha256,
            sealRecordSha256,
            recordCount,
            trialCount);
        return new PrivacySafeFinalEvidence(
            PrivacySafeFinalEvidence.EvidenceSchema,
            proofComplete,
            restorationVerified,
            receiptIndexVerified,
            sealedState,
            sealPassed,
            approvedPinSetSha256,
            proofPlanSha256,
            manifestSha256,
            journalHeadSha256,
            receiptIndexRecordSha256,
            finalRestorationRecordSha256,
            sealRecordSha256,
            recordCount,
            trialCount,
            ManifestV2.DomainSha256(EvidenceDomain, unsigned));
    }

    internal static PrivacySafeFinalEvidence Parse(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schema",
            "proofComplete",
            "restorationVerified",
            "receiptIndexVerified",
            "sealed",
            "sealPassed",
            "approvedPinSetSha256",
            "proofPlanSha256",
            "manifestSha256",
            "journalHeadSha256",
            "receiptIndexRecordSha256",
            "finalRestorationRecordSha256",
            "sealRecordSha256",
            "recordCount",
            "trialCount",
            "finalEvidenceSha256");
        if (StrictJson.RequireString(value["schema"], 64) !=
            PrivacySafeFinalEvidence.EvidenceSchema)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        PrivacySafeFinalEvidence parsed = Create(
            StrictJson.RequireBoolean(value["proofComplete"]),
            StrictJson.RequireBoolean(value["restorationVerified"]),
            StrictJson.RequireBoolean(value["receiptIndexVerified"]),
            StrictJson.RequireBoolean(value["sealed"]),
            StrictJson.RequireBoolean(value["sealPassed"]),
            ManifestInput.RequireSha256(value["approvedPinSetSha256"]),
            ManifestInput.RequireSha256(value["proofPlanSha256"]),
            ManifestInput.RequireSha256(value["manifestSha256"]),
            ManifestInput.RequireSha256(value["journalHeadSha256"]),
            ManifestInput.RequireSha256(value["receiptIndexRecordSha256"]),
            ManifestInput.RequireSha256(value["finalRestorationRecordSha256"]),
            ManifestInput.RequireSha256(value["sealRecordSha256"]),
            StrictJson.RequireInteger(value["recordCount"], 1, ContractConstants.JournalRecordMaximumCount),
            StrictJson.RequireInteger(value["trialCount"], 0, TrialMatrix.All.Count));
        if (ManifestInput.RequireSha256(value["finalEvidenceSha256"]) !=
            parsed.FinalEvidenceSha256)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        return parsed;
    }

    internal static JsonElement ToJsonElement(PrivacySafeFinalEvidence value) =>
        StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = value.Schema,
            ["proofComplete"] = value.ProofComplete,
            ["restorationVerified"] = value.RestorationVerified,
            ["receiptIndexVerified"] = value.ReceiptIndexVerified,
            ["sealed"] = value.Sealed,
            ["sealPassed"] = value.SealPassed,
            ["approvedPinSetSha256"] = value.ApprovedPinSetSha256,
            ["proofPlanSha256"] = value.ProofPlanSha256,
            ["manifestSha256"] = value.ManifestSha256,
            ["journalHeadSha256"] = value.JournalHeadSha256,
            ["receiptIndexRecordSha256"] = value.ReceiptIndexRecordSha256,
            ["finalRestorationRecordSha256"] = value.FinalRestorationRecordSha256,
            ["sealRecordSha256"] = value.SealRecordSha256,
            ["recordCount"] = value.RecordCount,
            ["trialCount"] = value.TrialCount,
            ["finalEvidenceSha256"] = value.FinalEvidenceSha256,
        });

    private static JsonElement UnsignedElement(
        bool proofComplete,
        bool restorationVerified,
        bool receiptIndexVerified,
        bool sealedState,
        bool sealPassed,
        string approvedPinSetSha256,
        string proofPlanSha256,
        string manifestSha256,
        string journalHeadSha256,
        string receiptIndexRecordSha256,
        string finalRestorationRecordSha256,
        string sealRecordSha256,
        int recordCount,
        int trialCount) => StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = PrivacySafeFinalEvidence.EvidenceSchema,
            ["proofComplete"] = proofComplete,
            ["restorationVerified"] = restorationVerified,
            ["receiptIndexVerified"] = receiptIndexVerified,
            ["sealed"] = sealedState,
            ["sealPassed"] = sealPassed,
            ["approvedPinSetSha256"] = approvedPinSetSha256,
            ["proofPlanSha256"] = proofPlanSha256,
            ["manifestSha256"] = manifestSha256,
            ["journalHeadSha256"] = journalHeadSha256,
            ["receiptIndexRecordSha256"] = receiptIndexRecordSha256,
            ["finalRestorationRecordSha256"] = finalRestorationRecordSha256,
            ["sealRecordSha256"] = sealRecordSha256,
            ["recordCount"] = recordCount,
            ["trialCount"] = trialCount,
        });
}

internal sealed class ExactRollbackSelector
{
    private readonly JsonElement _selector;

    internal ExactRollbackSelector(JsonElement selector)
    {
        _selector = selector.Clone();
    }

    internal JsonElement CloneJsonElement() => _selector.Clone();

    public override string ToString() => nameof(ExactRollbackSelector);
}

internal sealed record ExactTestSigningRollbackBinding(
    ExactRollbackSelector Selector,
    string RunId,
    string ManifestSha256,
    string TargetScopeSha256,
    string SourceAndPackageBindingSha256,
    string BaselineReadbackSha256,
    bool ElementPresent,
    bool? ElementValue)
{
    public override string ToString() => nameof(ExactTestSigningRollbackBinding);
}

internal sealed record ExactTestSigningForwardBinding(
    string RunId,
    string ManifestSha256,
    string TargetScopeSha256,
    string SourceAndPackageBindingSha256,
    string BaselineReadbackSha256,
    string VolumeIdentitySha256,
    string BootIdentitySha256,
    bool ElementPresent,
    bool? ElementValue,
    JsonElement SecurityBaseline)
{
    public override string ToString() => nameof(ExactTestSigningForwardBinding);
}

internal sealed record ExactBitLockerRollbackBinding(
    ExactRollbackSelector Selector,
    string RunId,
    string ManifestSha256,
    string TargetScopeSha256,
    string SourceAndPackageBindingSha256,
    string BaselineReadbackSha256,
    string VolumeIdentitySha256,
    string BaselineProtection,
    JsonElement SecurityBaseline)
{
    public override string ToString() => nameof(ExactBitLockerRollbackBinding);
}

internal sealed record ExactBitLockerForwardBinding(
    string RunId,
    string ManifestSha256,
    string TargetScopeSha256,
    string SourceAndPackageBindingSha256,
    string BaselineReadbackSha256,
    string VolumeIdentitySha256,
    string BaselineProtection,
    JsonElement SecurityBaseline)
{
    public override string ToString() => nameof(ExactBitLockerForwardBinding);
}

/// <summary>
/// Opaque, in-process approval capability. It cannot be parsed from JSON, argv,
/// environment variables, or caller-supplied booleans. A trusted authority must
/// issue it for the exact validated pin/machine/operation binding, and a service
/// invocation must activate it exactly once before any receipt-store mutation.
/// Production intentionally has no issuing authority in this software-only pack.
/// </summary>
internal sealed class ApprovalGrantV2
{
    private readonly string _bindingSha256;
    // 0 = issued, 1 = activated by the service, 2 = consumed immediately
    // before the one permitted initialization mutation.
    private int _state;

    private ApprovalGrantV2(string bindingSha256)
    {
        _bindingSha256 = bindingSha256;
    }

    internal static ApprovalGrantV2 IssueForTrustedSelfTestAuthority(
        ManifestV2.ValidatedPreflightV2 validatedPreflight)
    {
        ArgumentNullException.ThrowIfNull(validatedPreflight);
        return new ApprovalGrantV2(validatedPreflight.ApprovalBindingSha256);
    }

    internal bool TryActivate(ManifestV2.ValidatedPreflightV2 validatedPreflight)
    {
        ArgumentNullException.ThrowIfNull(validatedPreflight);
        return CryptographicOperations.FixedTimeEquals(
                Convert.FromHexString(_bindingSha256),
                Convert.FromHexString(validatedPreflight.ApprovalBindingSha256)) &&
            Interlocked.CompareExchange(ref _state, 1, 0) == 0;
    }

    internal void ConsumeForMutation(ManifestV2.ValidatedPreflightV2 validatedPreflight)
    {
        ArgumentNullException.ThrowIfNull(validatedPreflight);
        if (!CryptographicOperations.FixedTimeEquals(
                Convert.FromHexString(_bindingSha256),
                Convert.FromHexString(validatedPreflight.ApprovalBindingSha256)) ||
            Interlocked.CompareExchange(ref _state, 2, 1) != 1)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
    }

    public override string ToString() => nameof(ApprovalGrantV2);
}

/// <summary>
/// In-process-only bridge for Wvac.ProofOperator. It deliberately has no stdout,
/// argv or arbitrary-root surface. ReceiptStore verifies the complete journal
/// before every discovery, asset operation, snapshot or selector read.
/// </summary>
internal sealed class ReceiptOperatorFacade
{
    private readonly ReceiptStore _store;

    private ReceiptOperatorFacade(ReceiptStore store)
    {
        _store = store;
    }

    internal static ReceiptOperatorFacade CreateProduction() =>
        new(ReceiptStore.CreateProduction());

    internal static ReceiptOperatorFacade CreateForSelfTest(ReceiptStore store) =>
        new(store);

    internal string DiscoverActiveRunId() => _store.DiscoverVerifiedActiveRunId();

    internal ManifestV2.ValidatedPreflightV2 ValidatePreflightV2(JsonElement request) =>
        ManifestV2.ValidatedPreflightV2.Parse(request);

    internal RecoverySnapshot InitializeV2(
        ManifestV2.ValidatedPreflightV2 validatedPreflight,
        ReadOnlySpan<byte> privacyDigestKey,
        ApprovalGrantV2 approval)
    {
        ArgumentNullException.ThrowIfNull(validatedPreflight);
        ArgumentNullException.ThrowIfNull(approval);
        approval.ConsumeForMutation(validatedPreflight);
        string runId = Guid.NewGuid().ToString("D");
        ManifestInput manifest = validatedPreflight.Materialize(runId);
        _ = _store.InitializeWithDigestKey(manifest, privacyDigestKey);
        return _store.ReadRecoverySnapshot();
    }

    internal RecoverySnapshot InitializeForConsumedGrantV4(
        ManifestV2.ValidatedPreflightV2 validatedPreflight,
        ReadOnlySpan<byte> privacyDigestKey,
        ConsumedGrantInitializationBindingV4 binding)
    {
        ArgumentNullException.ThrowIfNull(validatedPreflight);
        ArgumentNullException.ThrowIfNull(binding);
        ManifestInput manifest = validatedPreflight.Materialize(binding.RunId);
        RequireManifestBindingV4(manifest, binding);
        _ = _store.InitializeWithDigestKeyForConsumedGrantV4(
            manifest,
            privacyDigestKey,
            binding);
        return _store.ReadRecoverySnapshot();
    }

    internal ConsumedGrantInitializationBindingV4
        DiscoverIncompleteInitializationBindingV4() =>
            _store.DiscoverIncompleteInitializationBindingV4();

    internal string? DiscoverInitializationStagingGrantIdV4() =>
        _store.DiscoverInitializationStagingGrantIdV4();

    internal string? DiscoverIncompleteInitializationCleanupGrantIdV4() =>
        _store.DiscoverIncompleteInitializationCleanupGrantIdV4();

    internal void CleanupInitializationStagingForConsumedGrantV4(
        ManifestV2.ValidatedPreflightV2 validatedPreflight,
        ConsumedGrantInitializationBindingV4 binding)
    {
        ArgumentNullException.ThrowIfNull(validatedPreflight);
        ArgumentNullException.ThrowIfNull(binding);
        ManifestInput manifest = validatedPreflight.Materialize(binding.RunId);
        RequireManifestBindingV4(manifest, binding);
        _store.CleanupInitializationStagingV4(manifest, binding);
    }

    internal RecoverySnapshot RecoverInitializationForConsumedGrantV4(
        ManifestV2.ValidatedPreflightV2 validatedPreflight,
        ConsumedGrantInitializationBindingV4 binding)
    {
        ArgumentNullException.ThrowIfNull(validatedPreflight);
        ArgumentNullException.ThrowIfNull(binding);
        ManifestInput manifest = validatedPreflight.Materialize(binding.RunId);
        RequireManifestBindingV4(manifest, binding);
        _ = _store.RecoverIncompleteInitializationV4(manifest, binding);
        return _store.ReadRecoverySnapshot();
    }

    internal void CleanupInitializationForConsumedGrantV4(
        ManifestV2.ValidatedPreflightV2 validatedPreflight,
        ConsumedGrantInitializationBindingV4 binding)
    {
        ArgumentNullException.ThrowIfNull(validatedPreflight);
        ArgumentNullException.ThrowIfNull(binding);
        ManifestInput manifest = validatedPreflight.Materialize(binding.RunId);
        RequireManifestBindingV4(manifest, binding);
        _store.CleanupIncompleteInitializationV4(manifest, binding);
    }

    private static void RequireManifestBindingV4(
        ManifestInput manifest,
        ConsumedGrantInitializationBindingV4 binding)
    {
        try
        {
            JsonElement pinSamples = manifest.PreflightEvidence.GetProperty("pinSamples");
            JsonElement firstPin = pinSamples[0];
            string observerCommit =
                firstPin.GetProperty("observerSourceCommit").GetString() ?? string.Empty;
            string observerTree =
                firstPin.GetProperty("observerSourceTree").GetString() ?? string.Empty;
            if (!FixedHexEquals(manifest.RunId, binding.RunId, uuid: true) ||
                !FixedHexEquals(manifest.SourceCommit, binding.SourceCommit) ||
                !FixedHexEquals(manifest.SourceTree, binding.SourceTree) ||
                !FixedHexEquals(observerCommit, binding.ObserverSourceCommit) ||
                !FixedHexEquals(observerTree, binding.ObserverSourceTree) ||
                !FixedHexEquals(
                    manifest.ApprovedPinSetSha256, binding.PinSetSha256) ||
                !FixedHexEquals(
                    manifest.TrialMatrixSha256,
                    binding.ProofOperationsSha256) ||
                !FixedHexEquals(
                    manifest.TargetScopeSha256,
                    binding.TargetScopeSha256))
            {
                throw new ReceiptException(Reason.InvalidRequest);
            }
        }
        catch (ReceiptException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or KeyNotFoundException or
                IndexOutOfRangeException or FormatException)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
    }

    private static bool FixedHexEquals(
        string left,
        string right,
        bool uuid = false)
    {
        if (uuid)
        {
            if (!ContractPatterns.IsUuidV4(left) ||
                !ContractPatterns.IsUuidV4(right))
            {
                return false;
            }
            byte[] leftUuid = System.Text.Encoding.ASCII.GetBytes(left);
            byte[] rightUuid = System.Text.Encoding.ASCII.GetBytes(right);
            try
            {
                return CryptographicOperations.FixedTimeEquals(leftUuid, rightUuid);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(leftUuid);
                CryptographicOperations.ZeroMemory(rightUuid);
            }
        }

        if (!((left.Length == 40 && ContractPatterns.IsGitObject(left)) ||
              (left.Length == 64 && ContractPatterns.IsSha256(left))) ||
            left.Length != right.Length)
        {
            return false;
        }
        byte[] leftBytes = Convert.FromHexString(left);
        byte[] rightBytes;
        try
        {
            rightBytes = Convert.FromHexString(right);
        }
        catch (FormatException)
        {
            CryptographicOperations.ZeroMemory(leftBytes);
            return false;
        }
        try
        {
            return CryptographicOperations.FixedTimeEquals(leftBytes, rightBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(leftBytes);
            CryptographicOperations.ZeroMemory(rightBytes);
        }
    }

    internal RecoverySnapshot RecoverInitializationV2(
        ManifestV2.ValidatedPreflightV2 validatedPreflight,
        ApprovalGrantV2 approval)
    {
        ArgumentNullException.ThrowIfNull(validatedPreflight);
        ArgumentNullException.ThrowIfNull(approval);
        string runId = _store.DiscoverIncompleteInitializationRunId();
        ManifestInput manifest = validatedPreflight.Materialize(runId);
        approval.ConsumeForMutation(validatedPreflight);
        _ = _store.RecoverIncompleteInitialization(manifest);
        return _store.ReadRecoverySnapshot();
    }

    internal void CleanupIncompleteInitialization() =>
        _store.CleanupIncompleteInitialization();

    internal RecoverySnapshot Append(string kind, JsonElement payload)
    {
        string runId = _store.DiscoverVerifiedActiveRunId();
        _ = _store.Append(new AppendRequest(runId, kind, payload.Clone()));
        return _store.ReadRecoverySnapshot();
    }

    internal bool CanAppendSecurityReadbackAsPass(JsonElement payload) =>
        _store.CanAppendSecurityReadbackAsPass(payload);

    internal bool CanAppendPreSecurityReadbackAsPass(JsonElement payload) =>
        _store.CanAppendPreSecurityReadbackAsPass(payload);

    internal bool CanAppendBitLockerSuspendedReadbackAsPass(JsonElement payload) =>
        _store.CanAppendBitLockerSuspendedReadbackAsPass(payload);

    internal bool CanAppendSecureBootOffReadbackAsPass(JsonElement payload) =>
        _store.CanAppendSecureBootOffReadbackAsPass(payload);

    internal bool CanAppendTestSigningOnReadbackAsPass(JsonElement payload) =>
        _store.CanAppendTestSigningOnReadbackAsPass(payload);

    internal RecoverySnapshot RecordCertificateMutationStarted(string evidenceSha256)
    {
        JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = "create-test-certificate",
            ["inverseId"] = "remove-test-certificate",
            ["evidenceSha256"] = evidenceSha256,
            ["pass"] = true,
        });
        return Append("mutation-started", payload);
    }

    internal RecoverySnapshot RecordCertificateMutationComplete(
        PartialCertificateRealizationV2 realization,
        string evidenceSha256)
    {
        ArgumentNullException.ThrowIfNull(realization);
        if (!realization.KeyPresent ||
            !realization.MyStorePresent ||
            !realization.RootStorePresent ||
            !realization.TrustedPublisherStorePresent ||
            realization.Thumbprint is null ||
            realization.PublicDerSha256 is null)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        StoredManifest manifest = _store.ReadRecoveryManifest();
        string keyContainerName = BindingDigests.CertificateKeyContainerName(manifest.RunId);
        JsonElement selectorData = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["subject"] = $"CN=WVAC Test {manifest.RunId}",
            ["friendlyName"] = $"WVAC Test {manifest.RunId}",
            ["thumbprint"] = realization.Thumbprint,
            ["publicDerSha256"] = realization.PublicDerSha256,
            ["keyContainerSha256"] = BindingDigests.Utf8(keyContainerName),
            ["storeSetSha256"] = BindingDigests.CertificateRollbackScope(),
        });
        return AppendCompletedMutation(
            manifest,
            "create-test-certificate",
            "remove-test-certificate",
            "certificate",
            selectorData,
            evidenceSha256,
            pass: true);
    }

    internal RecoverySnapshot RecordPartialCertificateMutationFailure(
        PartialCertificateRealizationV2 realization,
        string evidenceSha256)
    {
        ArgumentNullException.ThrowIfNull(realization);
        StoredManifest manifest = _store.ReadRecoveryManifest();
        string keyContainerName = BindingDigests.CertificateKeyContainerName(manifest.RunId);
        JsonElement selectorData = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["realization"] = "partial",
            ["subject"] = $"CN=WVAC Test {manifest.RunId}",
            ["friendlyName"] = $"WVAC Test {manifest.RunId}",
            ["keyStorageProvider"] = "Microsoft Software Key Storage Provider",
            ["machineKey"] = true,
            ["keyContainerName"] = keyContainerName,
            ["keyContainerSha256"] = BindingDigests.Utf8(keyContainerName),
            ["keyPresent"] = realization.KeyPresent,
            ["myStorePresent"] = realization.MyStorePresent,
            ["rootStorePresent"] = realization.RootStorePresent,
            ["trustedPublisherStorePresent"] = realization.TrustedPublisherStorePresent,
            ["thumbprint"] = realization.Thumbprint,
            ["publicDerSha256"] = realization.PublicDerSha256,
            ["cleanupOrder"] = new[] { "TrustedPublisher", "Root", "My", "CngKey" },
        });
        return AppendPartialMutationFailure(
            manifest,
            "create-test-certificate",
            "remove-test-certificate",
            "certificate",
            selectorData,
            evidenceSha256);
    }

    internal PartialSignedPackageRealizationV2 InspectPartialSignedPackageRealization() =>
        _store.InspectPartialSignedPackageRealization();

    internal RecoverySnapshot RecordSignedAssetsMutationStarted(string evidenceSha256)
    {
        JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = "create-signed-assets",
            ["inverseId"] = "remove-signed-assets",
            ["evidenceSha256"] = evidenceSha256,
            ["pass"] = true,
        });
        return Append("mutation-started", payload);
    }

    internal ExactBitLockerForwardBinding ReadExactBitLockerForwardBinding() =>
        _store.ReadExactBitLockerForwardBinding();

    internal ExactTestSigningForwardBinding ReadExactTestSigningForwardBinding() =>
        _store.ReadExactTestSigningForwardBinding();

    internal RecoverySnapshot RecordBitLockerMutationStarted(string evidenceSha256)
    {
        JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = "suspend-bitlocker",
            ["inverseId"] = "resume-bitlocker",
            ["evidenceSha256"] = evidenceSha256,
            ["pass"] = true,
        });
        return Append("mutation-started", payload);
    }

    internal RecoverySnapshot RecordSecureBootDisableMutationStarted(
        string evidenceSha256)
    {
        JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = "disable-secure-boot",
            ["inverseId"] = "enable-secure-boot",
            ["evidenceSha256"] = evidenceSha256,
            ["pass"] = true,
        });
        return Append("mutation-started", payload);
    }

    internal RecoverySnapshot RecordTestSigningMutationStarted(
        string evidenceSha256)
    {
        JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = "enable-testsigning",
            ["inverseId"] = "restore-testsigning",
            ["evidenceSha256"] = evidenceSha256,
            ["pass"] = true,
        });
        return Append("mutation-started", payload);
    }

    internal TestSigningEnablementReconciliationStatus
        ClassifyTestSigningEnablementReconciliation(
        JsonElement readbackPayload,
        string evidenceSha256)
    {
        ExactTestSigningForwardBinding binding =
            _store.ReadExactTestSigningForwardBinding();
        StoredManifest manifest = _store.ReadRecoveryManifest();
        JsonElement completionPayload = TestSigningMutationCompletePayload(
            manifest,
            binding,
            evidenceSha256,
            pass: true);
        return _store.ClassifyTestSigningEnablementReconciliation(
            completionPayload,
            readbackPayload);
    }

    internal RecoverySnapshot RecordTestSigningMutationComplete(
        string evidenceSha256,
        bool pass)
    {
        ExactTestSigningForwardBinding binding =
            _store.ReadExactTestSigningForwardBinding();
        StoredManifest manifest = _store.ReadRecoveryManifest();
        JsonElement selectorData = TestSigningSelectorData(manifest, binding);
        return AppendCompletedMutation(
            manifest,
            "enable-testsigning",
            "restore-testsigning",
            "testsigning",
            selectorData,
            evidenceSha256,
            pass);
    }

    internal SecureBootDisableReconciliationStatus
        ClassifySecureBootDisableReconciliation(
        JsonElement readbackPayload,
        string evidenceSha256)
    {
        StoredManifest manifest = _store.ReadRecoveryManifest();
        JsonElement completionPayload = SecureBootDisableMutationCompletePayload(
            manifest,
            evidenceSha256);
        return _store.ClassifySecureBootDisableReconciliation(
            completionPayload,
            readbackPayload);
    }

    internal RecoverySnapshot RecordSecureBootDisableMutationComplete(
        string evidenceSha256)
    {
        StoredManifest manifest = _store.ReadRecoveryManifest();
        JsonElement selectorData = SecureBootDisableSelectorData(manifest);
        return AppendCompletedMutation(
            manifest,
            "disable-secure-boot",
            "enable-secure-boot",
            "secure-boot",
            selectorData,
            evidenceSha256,
            pass: true);
    }

    internal RecoverySnapshot RecordSecureBootDisableMutationFailure(
        string evidenceSha256)
    {
        StoredManifest manifest = _store.ReadRecoveryManifest();
        JsonElement selectorData = SecureBootDisableSelectorData(manifest);
        return AppendCompletedMutation(
            manifest,
            "disable-secure-boot",
            "enable-secure-boot",
            "secure-boot",
            selectorData,
            evidenceSha256,
            pass: false);
    }

    internal RecoverySnapshot RecordBitLockerMutationComplete(
        string evidenceSha256,
        bool pass)
    {
        ExactBitLockerForwardBinding binding =
            _store.ReadExactBitLockerForwardBinding();
        StoredManifest manifest = _store.ReadRecoveryManifest();
        if (binding.RunId != manifest.RunId ||
            binding.ManifestSha256 != ManifestSha256(manifest) ||
            binding.TargetScopeSha256 != manifest.TargetScopeSha256 ||
            binding.SourceAndPackageBindingSha256 !=
                BindingDigests.SourceAndPackage(manifest) ||
            binding.BaselineReadbackSha256 != manifest.BaselineSha256 ||
            binding.BaselineProtection != "On")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        JsonElement selectorData = StrictJson.ToElement(
            new Dictionary<string, object?>
            {
                ["volumeIdentitySha256"] = binding.VolumeIdentitySha256,
                ["baselineReadbackSha256"] = binding.BaselineReadbackSha256,
                ["baselineProtection"] = binding.BaselineProtection,
            });
        return AppendCompletedMutation(
            manifest,
            "suspend-bitlocker",
            "resume-bitlocker",
            "bitlocker",
            selectorData,
            evidenceSha256,
            pass);
    }

    internal RecoverySnapshot RecordPartialSignedAssetsMutationFailure(string evidenceSha256)
    {
        PartialSignedPackageRealizationV2 realization =
            _store.InspectPartialSignedPackageRealization();
        StoredManifest manifest = _store.ReadRecoveryManifest();
        string state = realization.State switch
        {
            PartialSignedPackageStateV2.Absent => "absent",
            PartialSignedPackageStateV2.Staging =>
                realization.InfSha256 is null &&
                realization.SysSha256 is null &&
                realization.CatSha256 is null
                    ? "absent"
                    : "staging",
            PartialSignedPackageStateV2.Present => "present",
            _ => throw new ReceiptException(Reason.InvalidRequest),
        };
        JsonElement selectorData = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["realization"] = "partial",
            ["canonicalPackageBindingSha256"] = BindingDigests.Package(manifest),
            ["assetState"] = state,
            ["files"] = new Dictionary<string, object?>
            {
                ["VirtualAudioCable.inf"] = realization.InfSha256,
                ["wvac.sys"] = realization.SysSha256,
                ["wvac.cat"] = realization.CatSha256,
            },
        });
        return AppendPartialMutationFailure(
            manifest,
            "create-signed-assets",
            "remove-signed-assets",
            "signed-assets",
            selectorData,
            evidenceSha256);
    }

    internal RecoverySnapshot Verify() => _store.ReadRecoverySnapshot();

    internal RecoverySnapshot RecordReceiptIndex()
    {
        string runId = _store.DiscoverVerifiedActiveRunId();
        _ = _store.RecordReceiptIndex(runId);
        return _store.ReadRecoverySnapshot();
    }

    internal RecoverySnapshot RecordSignedAssets()
    {
        string runId = _store.DiscoverVerifiedActiveRunId();
        _ = _store.RecordSignedAssets(runId);
        return _store.ReadRecoverySnapshot();
    }

    internal RecoverySnapshot Seal()
    {
        string runId = _store.DiscoverVerifiedActiveRunId();
        _ = _store.Seal(runId);
        return _store.ReadRecoverySnapshot();
    }

    internal StoredManifest ReadManifest() =>
        _store.ReadRecoveryManifest();

    /// <summary>
    /// Returns a fresh caller-owned plaintext array. The caller must zeroize it
    /// with CryptographicOperations.ZeroMemory immediately after its child use.
    /// </summary>
    internal byte[] ReadDigestKey() => _store.ReadDigestKeyAsset();

    internal void DeleteDigestKey() => _store.DeleteDigestKeyAsset();

    internal void CreateEndpointSelector(string deviceInstanceId, string publishedInf) =>
        _store.CreateEndpointSelectorAsset(deviceInstanceId, publishedInf);

    internal EndpointSelectorAsset ReadEndpointSelector() =>
        _store.ReadEndpointSelectorAsset();

    internal void DeleteEndpointSelector() => _store.DeleteEndpointSelectorAsset();

    internal ProtectedPackageWorkspaceLease CreateProtectedPackageWorkspace(
        ReadOnlySpan<byte> inf,
        ReadOnlySpan<byte> sys,
        ReadOnlySpan<byte> cat) =>
        _store.CreateProtectedPackageWorkspace(inf, sys, cat);

    internal ProtectedSignedPackageLease CommitSignedPackage(
        ProtectedPackageWorkspaceLease workspace,
        string evidenceSha256)
    {
        ArgumentNullException.ThrowIfNull(workspace);
        return _store.CommitProtectedPackageWorkspace(workspace, evidenceSha256);
    }

    internal ProtectedSignedPackageLease AcquireSignedPackage() =>
        _store.AcquireSignedPackageCustody();

    internal RecoverySnapshot RecordInstalledDriverPackage(
        ProtectedSignedPackageLease packageLease,
        InstalledDriverPackageReadbackV2 readback,
        string evidenceSha256,
        bool pass)
    {
        ArgumentNullException.ThrowIfNull(packageLease);
        ArgumentNullException.ThrowIfNull(readback);
        return _store.RecordInstalledDriverPackage(
            packageLease,
            readback,
            evidenceSha256,
            pass);
    }

    internal RecoverySnapshot RecordInstallWindowStart(
        InstallWindowStartEvidenceV2 evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        RecoverySnapshot state = Verify();
        if (state.Phase != "InstallWindowStart" ||
            state.TestSigningOnReadbackSha256 is null)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_PROTECTED_INSTALL_WINDOW_START_V2",
            ["observerRunSetId"] = evidence.ObserverRunSetId,
            ["observerRunSha256"] = HashUtf8(evidence.ObserverRunSetId),
            ["readyPublic"] = evidence.ReadyPublic,
            ["testSigningOnReadbackSha256"] = state.TestSigningOnReadbackSha256,
            ["snapshotFirst"] = evidence.SnapshotFirst,
            ["snapshotFirstExitCode"] = evidence.SnapshotFirstExitCode,
            ["snapshotSecond"] = evidence.SnapshotSecond,
            ["snapshotSecondExitCode"] = evidence.SnapshotSecondExitCode,
        });
        return Append("install-window-start", payload);
    }

    internal RecoverySnapshot RecordRootDeviceMutationStarted(string evidenceSha256) =>
        RecordInstallMutationStarted(
            "create-root-device",
            "remove-root-device",
            evidenceSha256);

    internal RecoverySnapshot RecordRootDeviceMutationComplete(
        string deviceInstanceId,
        string evidenceSha256,
        bool pass)
    {
        StoredManifest manifest = ReadManifest();
        JsonElement selectorData = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["deviceInstanceId"] = deviceInstanceId,
            ["hardwareId"] = "Root\\FukaminVirtualAudioCable",
        });
        return AppendCompletedMutation(
            manifest,
            "create-root-device",
            "remove-root-device",
            "root-device",
            selectorData,
            evidenceSha256,
            pass);
    }

    internal RecoverySnapshot RecordDriverPackageMutationStarted(string evidenceSha256) =>
        RecordInstallMutationStarted(
            "install-driver-package",
            "delete-driver-package",
            evidenceSha256);

    internal RecoverySnapshot RecordPostInstallProbe(PostInstallProbeEvidenceV2 evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        RecoverySnapshot state = Verify();
        int sample = state.Phase switch
        {
            "ProbeOne" => 1,
            "ProbeTwo" => 2,
            _ => throw new ReceiptException(Reason.TransitionRejected),
        };
        StoredManifest manifest = ReadManifest();
        EndpointSelectorAsset selector = ReadEndpointSelector();
        JsonElement snapshotDetails = evidence.SnapshotResult.GetProperty("details");
        JsonElement attestationDetails = evidence.AttestationResult.GetProperty("details");
        string inventory = RequireWireSha256(
            snapshotDetails.GetProperty("audioInventoryDigest"));
        string counts = CanonicalObjectSha256(snapshotDetails.GetProperty("counts"));
        string attestation = RequireWireSha256(
            attestationDetails.GetProperty("evidence_hmac_sha256"));
        int activeEndpointCount = attestationDetails
            .GetProperty("active_target_endpoint_count").GetInt32();
        bool pass = evidence.SnapshotExitCode == 0 &&
            evidence.AttestationExitCode == 0 &&
            evidence.SnapshotResult.GetProperty("status").GetString() == "snapshot_digest" &&
            evidence.SnapshotResult.GetProperty("defaults_unchanged").GetBoolean() &&
            evidence.AttestationResult.GetProperty("status").GetString() ==
                "attestation_probe_pass" &&
            evidence.AttestationResult.GetProperty("defaults_unchanged").GetBoolean() &&
            attestationDetails.GetProperty("attested").GetBoolean();
        JsonElement receipt = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.ProbeReceiptSchema,
            ["runId"] = manifest.RunId,
            ["manifestSha256"] = ManifestSha256(manifest),
            ["sourceCommit"] = manifest.SourceCommit,
            ["sourceTree"] = manifest.SourceTree,
            ["packageSha256"] = manifest.PackageSha256,
            ["toolPins"] = manifest.ToolPins,
            ["baselineSha256"] = manifest.BaselineSha256,
            ["selectorSha256"] = CanonicalObjectSha256(selector.ToJsonElement()),
            ["sample"] = sample,
            ["snapshotResult"] = evidence.SnapshotResult,
            ["snapshotExitCode"] = evidence.SnapshotExitCode,
            ["attestationResult"] = evidence.AttestationResult,
            ["attestationExitCode"] = evidence.AttestationExitCode,
            ["pass"] = pass,
        });
        JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["sample"] = sample,
            ["probeReceiptSha256"] = CanonicalObjectSha256(receipt),
            ["probeReceipt"] = receipt,
            ["attestationHmacSha256"] = attestation,
            ["audioInventorySha256"] = inventory,
            ["countVectorSha256"] = counts,
            ["activeEndpointCount"] = activeEndpointCount,
            ["pass"] = pass,
        });
        return Append("post-install-probe", payload);
    }

    internal RecoverySnapshot RecordInstallWindowComplete(
        InstallWindowCompleteEvidenceV2 evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        RecoverySnapshot state = Verify();
        if (state.Phase != "InstallWindowComplete" ||
            state.TestSigningOnReadbackSha256 is null ||
            state.InstallObserverRunSetId is null)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_PROTECTED_INSTALL_WINDOW_COMPLETE_V2",
            ["observerRunSetId"] = state.InstallObserverRunSetId,
            ["readyPublic"] = evidence.ReadyPublic,
            ["finalPublic"] = evidence.FinalPublic,
            ["processExitCode"] = evidence.ProcessExitCode,
            ["testSigningOnReadbackSha256"] = state.TestSigningOnReadbackSha256,
            ["snapshotFirst"] = evidence.SnapshotFirst,
            ["snapshotFirstExitCode"] = evidence.SnapshotFirstExitCode,
            ["snapshotSecond"] = evidence.SnapshotSecond,
            ["snapshotSecondExitCode"] = evidence.SnapshotSecondExitCode,
            ["diagnosticProbeFirst"] = evidence.DiagnosticProbeFirst,
            ["diagnosticProbeFirstExitCode"] = evidence.DiagnosticProbeFirstExitCode,
            ["diagnosticProbeSecond"] = evidence.DiagnosticProbeSecond,
            ["diagnosticProbeSecondExitCode"] = evidence.DiagnosticProbeSecondExitCode,
            ["analyzerSelftest"] = evidence.AnalyzerSelftest,
        });
        return Append("install-window-complete", payload);
    }

    internal RecoverySnapshot RecordTrialObserverReady(
        TrialObserverReadyEvidenceV2 evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        string runId = _store.DiscoverVerifiedActiveRunId();
        _ = _store.RecordTrialObserverReady(runId, evidence);
        return _store.ReadRecoverySnapshot();
    }

    internal RecoverySnapshot RecordTrialVerifyComplete(TrialVerifyEvidenceV2 evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        string runId = _store.DiscoverVerifiedActiveRunId();
        _ = _store.RecordTrialVerifyComplete(runId, evidence);
        return _store.ReadRecoverySnapshot();
    }

    internal RecoverySnapshot RecordTrialObserverComplete(
        TrialObserverCompleteEvidenceV2 evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        string runId = _store.DiscoverVerifiedActiveRunId();
        _ = _store.RecordTrialObserverComplete(runId, evidence);
        return _store.ReadRecoverySnapshot();
    }

    internal SignedPackageAsset ReadSignedPackage() => _store.ReadSignedPackageAsset();

    internal void DeleteSignedPackage() => _store.DeleteSignedPackageAsset();

    internal RecoverySnapshot ReadRecoverySnapshot() => _store.ReadRecoverySnapshot();

    internal PrivacySafeFinalEvidence ReadPrivacySafeFinalEvidence() =>
        _store.ReadPrivacySafeFinalEvidence();

    internal PrivacySafeFinalEvidence CleanupSealedRun() => _store.CleanupSealedRun();

    /// <summary>
    /// Returns a redacted-display immutable owner only after a full authenticated
    /// journal replay. CloneJsonElement yields the exact raw device, certificate or
    /// rollback selector; it must remain in-process and must never be logged or
    /// serialized to public output, argv or environment variables.
    /// </summary>
    internal ExactRollbackSelector ReadExactRollbackSelector(string forwardId) =>
        _store.ReadExactRollbackSelector(forwardId);

    internal ExactTestSigningRollbackBinding ReadExactTestSigningRollbackBinding() =>
        _store.ReadExactTestSigningRollbackBinding();

    internal ExactBitLockerRollbackBinding ReadExactBitLockerRollbackBinding() =>
        _store.ReadExactBitLockerRollbackBinding();

    internal string? ReadHistoricalBitLockerVolumeIdentitySha256() =>
        _store.ReadHistoricalBitLockerVolumeIdentitySha256();

    private static string ManifestSha256(StoredManifest manifest)
    {
        byte[] bytes = StrictJson.Canonicalize(StrictJson.ToElement(manifest));
        try
        {
            return StrictJson.Sha256Hex(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private RecoverySnapshot RecordInstallMutationStarted(
        string forwardId,
        string inverseId,
        string evidenceSha256)
    {
        JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = forwardId,
            ["inverseId"] = inverseId,
            ["evidenceSha256"] = evidenceSha256,
            ["pass"] = true,
        });
        return Append("mutation-started", payload);
    }

    private static string HashUtf8(string value) =>
        StrictJson.Sha256Hex(System.Text.Encoding.UTF8.GetBytes(value));

    private static string CanonicalObjectSha256(JsonElement value)
    {
        byte[] bytes = StrictJson.Canonicalize(value);
        try
        {
            return StrictJson.Sha256Hex(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static string RequireWireSha256(JsonElement value)
    {
        string? wire = value.GetString();
        if (wire is null || wire.Length != 64 ||
            !wire.All(static character => Uri.IsHexDigit(character)))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        return wire.ToLowerInvariant();
    }

    private RecoverySnapshot AppendPartialMutationFailure(
        StoredManifest manifest,
        string forwardId,
        string inverseId,
        string selectorType,
        JsonElement selectorData,
        string evidenceSha256)
    {
        return AppendCompletedMutation(
            manifest,
            forwardId,
            inverseId,
            selectorType,
            selectorData,
            evidenceSha256,
            pass: false);
    }

    private RecoverySnapshot AppendCompletedMutation(
        StoredManifest manifest,
        string forwardId,
        string inverseId,
        string selectorType,
        JsonElement selectorData,
        string evidenceSha256,
        bool pass)
    {
        JsonElement payload = CompletedMutationPayload(
            manifest,
            forwardId,
            inverseId,
            selectorType,
            selectorData,
            evidenceSha256,
            pass);
        return Append("mutation-complete", payload);
    }

    private static JsonElement SecureBootDisableMutationCompletePayload(
        StoredManifest manifest,
        string evidenceSha256) => CompletedMutationPayload(
            manifest,
            "disable-secure-boot",
            "enable-secure-boot",
            "secure-boot",
            SecureBootDisableSelectorData(manifest),
            evidenceSha256,
            pass: true);

    private static JsonElement SecureBootDisableSelectorData(
        StoredManifest manifest) => StrictJson.ToElement(
            new Dictionary<string, object?>
            {
                ["baselineReadbackSha256"] = manifest.BaselineSha256,
                ["baselineEnabled"] = manifest.SecurityBaseline
                    .GetProperty("secureBoot").GetBoolean(),
            });

    private static JsonElement TestSigningMutationCompletePayload(
        StoredManifest manifest,
        ExactTestSigningForwardBinding binding,
        string evidenceSha256,
        bool pass) => CompletedMutationPayload(
            manifest,
            "enable-testsigning",
            "restore-testsigning",
            "testsigning",
            TestSigningSelectorData(manifest, binding),
            evidenceSha256,
            pass);

    private static JsonElement TestSigningSelectorData(
        StoredManifest manifest,
        ExactTestSigningForwardBinding binding)
    {
        if (binding.RunId != manifest.RunId ||
            binding.ManifestSha256 != ManifestSha256(manifest) ||
            binding.TargetScopeSha256 != manifest.TargetScopeSha256 ||
            binding.SourceAndPackageBindingSha256 !=
                BindingDigests.SourceAndPackage(manifest) ||
            binding.BaselineReadbackSha256 != manifest.BaselineSha256)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["baselineReadbackSha256"] = binding.BaselineReadbackSha256,
            ["elementPresent"] = binding.ElementPresent,
            ["elementValue"] = binding.ElementValue,
        });
    }

    private static JsonElement CompletedMutationPayload(
        StoredManifest manifest,
        string forwardId,
        string inverseId,
        string selectorType,
        JsonElement selectorData,
        string evidenceSha256,
        bool pass)
    {
        byte[] manifestBytes = StrictJson.Canonicalize(StrictJson.ToElement(manifest));
        string manifestSha256;
        try
        {
            manifestSha256 = StrictJson.Sha256Hex(manifestBytes);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(manifestBytes);
        }

        JsonElement selector = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.RollbackSelectorSchema,
            ["runId"] = manifest.RunId,
            ["manifestSha256"] = manifestSha256,
            ["forwardId"] = forwardId,
            ["inverseId"] = inverseId,
            ["targetScopeSha256"] = manifest.TargetScopeSha256,
            ["sourceAndPackageBindingSha256"] = BindingDigests.SourceAndPackage(manifest),
            ["selectorType"] = selectorType,
            ["selectorData"] = selectorData,
        });
        byte[] selectorBytes = StrictJson.Canonicalize(selector);
        string selectorSha256;
        try
        {
            selectorSha256 = StrictJson.Sha256Hex(selectorBytes);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(selectorBytes);
        }

        JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = forwardId,
            ["inverseId"] = inverseId,
            ["selectorSha256"] = selectorSha256,
            ["selector"] = selector,
            ["evidenceSha256"] = evidenceSha256,
            ["pass"] = pass,
        });
        return payload;
    }
}
