using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal sealed record DetachedOwnerGrantExpectationV4(
    string SourceCommit,
    string SourceTree,
    string ObserverSourceCommit,
    string ObserverSourceTree,
    string PinSetSha256,
    string PreapprovalEvidenceSha256,
    string ProofOperationsSha256);

internal sealed class OwnerApprovalSigningRequestV4
{
    private OwnerApprovalSigningRequestV4(
        string runId,
        string sourceCommit,
        string sourceTree,
        string observerSourceCommit,
        string observerSourceTree,
        string pinSetSha256,
        string preapprovalEvidenceSha256,
        string proofOperationsSha256)
    {
        if (!ContractPatterns.IsRunId(runId) ||
            !ContractPatterns.IsGitObject(sourceCommit) ||
            !ContractPatterns.IsGitObject(sourceTree) ||
            !ContractPatterns.IsGitObject(observerSourceCommit) ||
            !ContractPatterns.IsGitObject(observerSourceTree) ||
            !ContractPatterns.IsSha256(pinSetSha256) ||
            !ContractPatterns.IsSha256(preapprovalEvidenceSha256) ||
            !ContractPatterns.IsSha256(proofOperationsSha256))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        RunId = runId;
        SourceCommit = sourceCommit;
        SourceTree = sourceTree;
        ObserverSourceCommit = observerSourceCommit;
        ObserverSourceTree = observerSourceTree;
        PinSetSha256 = pinSetSha256;
        PreapprovalEvidenceSha256 = preapprovalEvidenceSha256;
        ProofOperationsSha256 = proofOperationsSha256;
        TargetScopeSha256 = ManifestV2.ComputeTargetScope(runId);
    }

    internal string RunId { get; }
    internal string SourceCommit { get; }
    internal string SourceTree { get; }
    internal string ObserverSourceCommit { get; }
    internal string ObserverSourceTree { get; }
    internal string PinSetSha256 { get; }
    internal string PreapprovalEvidenceSha256 { get; }
    internal string ProofOperationsSha256 { get; }
    internal string TargetScopeSha256 { get; }

    internal DetachedOwnerGrantExpectationV4 Expectation => new(
        SourceCommit,
        SourceTree,
        ObserverSourceCommit,
        ObserverSourceTree,
        PinSetSha256,
        PreapprovalEvidenceSha256,
        ProofOperationsSha256);

    internal static OwnerApprovalSigningRequestV4 Create(
        PreapprovalEvidence evidence,
        string runId)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        return new OwnerApprovalSigningRequestV4(
            runId,
            evidence.SourceCommit,
            evidence.SourceTree,
            evidence.ObserverSourceCommit,
            evidence.ObserverSourceTree,
            evidence.PinSetSha256,
            evidence.PreapprovalEvidenceSha256,
            evidence.ProofOperationsSha256);
    }

    internal static OwnerApprovalSigningRequestV4 FromValidatedPreflight(
        ManifestV2.ValidatedPreflightV2 validatedPreflight,
        string runId,
        string preapprovalEvidenceSha256)
    {
        ArgumentNullException.ThrowIfNull(validatedPreflight);
        ManifestInput manifest;
        try
        {
            manifest = validatedPreflight.Materialize(runId);
            JsonElement firstPin = manifest.PreflightEvidence
                .GetProperty("pinSamples")[0];
            return new OwnerApprovalSigningRequestV4(
                runId,
                manifest.SourceCommit,
                manifest.SourceTree,
                firstPin.GetProperty("observerSourceCommit").GetString()!,
                firstPin.GetProperty("observerSourceTree").GetString()!,
                manifest.ApprovedPinSetSha256,
                preapprovalEvidenceSha256,
                manifest.TrialMatrixSha256);
        }
        catch (OperatorException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is ReceiptException or InvalidOperationException or
                KeyNotFoundException or IndexOutOfRangeException)
        {
            throw new OperatorException(OperatorReason.BindingMismatch);
        }
    }

    internal static OwnerApprovalSigningRequestV4 FromSignedGrant(
        string runId,
        string targetScopeSha256,
        string sourceCommit,
        string sourceTree,
        string observerSourceCommit,
        string observerSourceTree,
        string pinSetSha256,
        string preapprovalEvidenceSha256,
        string proofOperationsSha256)
    {
        OwnerApprovalSigningRequestV4 request = new(
            runId,
            sourceCommit,
            sourceTree,
            observerSourceCommit,
            observerSourceTree,
            pinSetSha256,
            preapprovalEvidenceSha256,
            proofOperationsSha256);
        if (!ContractPatterns.IsSha256(targetScopeSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                request.TargetScopeSha256,
                targetScopeSha256))
        {
            throw new OperatorException(OperatorReason.BindingMismatch);
        }
        return request;
    }

    internal bool Matches(OwnerApprovalSigningRequestV4 other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return OwnerApprovalTrustRootV1.FixedEquals(RunId, other.RunId) &&
            OwnerApprovalTrustRootV1.FixedEquals(SourceCommit, other.SourceCommit) &&
            OwnerApprovalTrustRootV1.FixedEquals(SourceTree, other.SourceTree) &&
            OwnerApprovalTrustRootV1.FixedEquals(
                ObserverSourceCommit, other.ObserverSourceCommit) &&
            OwnerApprovalTrustRootV1.FixedEquals(
                ObserverSourceTree, other.ObserverSourceTree) &&
            OwnerApprovalTrustRootV1.FixedEquals(PinSetSha256, other.PinSetSha256) &&
            OwnerApprovalTrustRootV1.FixedEquals(
                PreapprovalEvidenceSha256, other.PreapprovalEvidenceSha256) &&
            OwnerApprovalTrustRootV1.FixedEquals(
                ProofOperationsSha256, other.ProofOperationsSha256) &&
            OwnerApprovalTrustRootV1.FixedEquals(
                TargetScopeSha256, other.TargetScopeSha256);
    }

    internal JsonElement ToJson() => StrictJson.ToElement(
        new Dictionary<string, object?>
        {
            ["schema"] = OperatorContract.OwnerApprovalSigningRequestSchema,
            ["runId"] = RunId,
            ["sourceCommit"] = SourceCommit,
            ["sourceTree"] = SourceTree,
            ["observerSourceCommit"] = ObserverSourceCommit,
            ["observerSourceTree"] = ObserverSourceTree,
            ["pinSetSha256"] = PinSetSha256,
            ["preapprovalEvidenceSha256"] = PreapprovalEvidenceSha256,
            ["proofOperationsSha256"] = ProofOperationsSha256,
            ["targetScopeSha256"] = TargetScopeSha256,
        });

    public override string ToString() => nameof(OwnerApprovalSigningRequestV4);
}

internal sealed record DetachedOwnerGrantIssuanceV4(
    string GrantId,
    string RunId,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc);

internal sealed class VerifiedDetachedOwnerGrantV4
{
    private int _consumeStarted;

    private VerifiedDetachedOwnerGrantV4(
        string trustRootId,
        string verificationKeyIdSha256,
        int trustRevision,
        string trustDocumentSha256,
        string grantId,
        string runId,
        string targetScopeSha256,
        string bindingSha256,
        DateTimeOffset issuedAtUtc,
        DateTimeOffset expiresAtUtc,
        OwnerApprovalClockStamp verificationStamp,
        DetachedOwnerGrantExpectationV4 verifiedExpectation)
    {
        TrustRootId = trustRootId;
        VerificationKeyIdSha256 = verificationKeyIdSha256;
        TrustRevision = trustRevision;
        TrustDocumentSha256 = trustDocumentSha256;
        GrantId = grantId;
        RunId = runId;
        TargetScopeSha256 = targetScopeSha256;
        BindingSha256 = bindingSha256;
        IssuedAtUtc = issuedAtUtc;
        ExpiresAtUtc = expiresAtUtc;
        VerificationStamp = verificationStamp;
        VerifiedExpectation = verifiedExpectation;
    }

    internal string TrustRootId { get; }

    internal string VerificationKeyIdSha256 { get; }

    internal int TrustRevision { get; }

    internal string TrustDocumentSha256 { get; }

    internal string GrantId { get; }

    internal string RunId { get; }

    internal string TargetScopeSha256 { get; }

    internal string BindingSha256 { get; }

    internal DateTimeOffset IssuedAtUtc { get; }

    internal DateTimeOffset ExpiresAtUtc { get; }

    internal OwnerApprovalClockStamp VerificationStamp { get; }

    internal DetachedOwnerGrantExpectationV4 VerifiedExpectation { get; }

    internal bool TryBeginConsume() =>
        Interlocked.CompareExchange(ref _consumeStarted, 1, 0) == 0;

    internal static VerifiedDetachedOwnerGrantV4 Create(
        string trustRootId,
        string verificationKeyIdSha256,
        int trustRevision,
        string trustDocumentSha256,
        string grantId,
        string runId,
        string targetScopeSha256,
        string bindingSha256,
        DateTimeOffset issuedAtUtc,
        DateTimeOffset expiresAtUtc,
        OwnerApprovalClockStamp verificationStamp,
        DetachedOwnerGrantExpectationV4 verifiedExpectation) => new(
            trustRootId,
            verificationKeyIdSha256,
            trustRevision,
            trustDocumentSha256,
            grantId,
            runId,
            targetScopeSha256,
            bindingSha256,
            issuedAtUtc,
            expiresAtUtc,
            verificationStamp,
            verifiedExpectation);
}

internal sealed class OwnerApprovalTrustRootV1
{
    internal const string Schema = "WVAC_OWNER_APPROVAL_TRUST_ROOT_V1";
    internal const string ActiveStatus = "active";
    internal const string RevokedStatus = "revoked";
    internal const int MaximumRevokedGrantIds = 64;
    internal const string P256CurveOid = "1.2.840.10045.3.1.7";

    private readonly HashSet<string> _revokedGrantIds;

    private OwnerApprovalTrustRootV1(
        string trustRootId,
        int revision,
        string status,
        string verificationKeyIdSha256,
        byte[] subjectPublicKeyInfo,
        string trustDocumentSha256,
        DateTimeOffset validFromUtc,
        DateTimeOffset validUntilUtc,
        DateTimeOffset? revokedBeforeUtc,
        HashSet<string> revokedGrantIds)
    {
        TrustRootId = trustRootId;
        Revision = revision;
        Status = status;
        VerificationKeyIdSha256 = verificationKeyIdSha256;
        SubjectPublicKeyInfo = subjectPublicKeyInfo;
        TrustDocumentSha256 = trustDocumentSha256;
        ValidFromUtc = validFromUtc;
        ValidUntilUtc = validUntilUtc;
        RevokedBeforeUtc = revokedBeforeUtc;
        _revokedGrantIds = revokedGrantIds;
    }

    internal string TrustRootId { get; }

    internal int Revision { get; }

    internal string Status { get; }

    internal string VerificationKeyIdSha256 { get; }

    private byte[] SubjectPublicKeyInfo { get; }

    internal string TrustDocumentSha256 { get; }

    internal DateTimeOffset ValidFromUtc { get; }

    internal DateTimeOffset ValidUntilUtc { get; }

    internal DateTimeOffset? RevokedBeforeUtc { get; }

    internal ECDsa CreateVerificationKey()
    {
        try
        {
            ECDsa key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(SubjectPublicKeyInfo, out int consumed);
            if (consumed != SubjectPublicKeyInfo.Length)
            {
                key.Dispose();
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            RequireP256Key(key);
            return key;
        }
        catch (OperatorException)
        {
            throw;
        }
        catch (CryptographicException)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    internal static OwnerApprovalTrustRootV1 Parse(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        try
        {
            using JsonDocument document = StrictJson.Parse(bytes);
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                document.RootElement,
                "schema", "trustRootId", "revision", "status", "signatureAlgorithm",
                "verificationKeyIdSha256", "subjectPublicKeyInfoBase64",
                "validFromUtc", "validUntilUtc", "revokedBeforeUtc",
                "revokedGrantIds");
            StrictJson.RequireLiteral(value["schema"], Schema);
            string trustRootId = StrictJson.RequireRunId(value["trustRootId"]);
            int revision = StrictJson.RequireInteger(
                value["revision"], 1, int.MaxValue);
            string status = StrictJson.RequireOneOf(
                value["status"], ActiveStatus, RevokedStatus);
            StrictJson.RequireLiteral(
                value["signatureAlgorithm"],
                DetachedOwnerGrantVerifierV4.SignatureAlgorithm);
            string keyId = StrictJson.RequireSha256(
                value["verificationKeyIdSha256"]);
            byte[] publicKey;
            try
            {
                publicKey = Convert.FromBase64String(
                    StrictJson.RequireString(value["subjectPublicKeyInfoBase64"], 256));
            }
            catch (FormatException)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            try
            {
                if (publicKey.Length is < 64 or > 256 ||
                    !FixedEquals(StrictJson.Sha256Hex(publicKey), keyId))
                {
                    throw new OperatorException(OperatorReason.ApprovalRequired);
                }
                using ECDsa key = ECDsa.Create();
                key.ImportSubjectPublicKeyInfo(publicKey, out int consumed);
                if (consumed != publicKey.Length)
                {
                    throw new OperatorException(OperatorReason.ApprovalRequired);
                }
                RequireP256Key(key);

                DateTimeOffset validFrom = OwnerApprovalTime.ParseUtc(
                    value["validFromUtc"]);
                DateTimeOffset validUntil = OwnerApprovalTime.ParseUtc(
                    value["validUntilUtc"]);
                DateTimeOffset? revokedBefore = value["revokedBeforeUtc"].ValueKind ==
                    JsonValueKind.Null
                        ? null
                        : OwnerApprovalTime.ParseUtc(value["revokedBeforeUtc"]);
                if (validUntil <= validFrom ||
                    (revokedBefore.HasValue && revokedBefore.Value < validFrom))
                {
                    throw new OperatorException(OperatorReason.ApprovalRequired);
                }

                HashSet<string> revokedIds = ParseRevokedGrantIds(
                    value["revokedGrantIds"]);
                byte[] canonicalTrust = StrictJson.Canonicalize(document.RootElement);
                string trustDocumentSha256;
                try
                {
                    trustDocumentSha256 = StrictJson.Sha256Hex(canonicalTrust);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(canonicalTrust);
                }
                return new OwnerApprovalTrustRootV1(
                    trustRootId,
                    revision,
                    status,
                    keyId,
                    publicKey.ToArray(),
                    trustDocumentSha256,
                    validFrom,
                    validUntil,
                    revokedBefore,
                    revokedIds);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(publicKey);
            }
        }
        catch (OperatorException exception) when (
            exception.Reason is OperatorReason.InvalidRequest or
                OperatorReason.BindingMismatch)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        catch (CryptographicException)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    internal void RequireGrantAllowed(
        string grantId,
        DateTimeOffset issuedAtUtc,
        DateTimeOffset nowUtc)
    {
        DateTimeOffset now = nowUtc.ToUniversalTime();
        DateTimeOffset issued = issuedAtUtc.ToUniversalTime();
        if (!string.Equals(Status, ActiveStatus, StringComparison.Ordinal) ||
            now < ValidFromUtc || now >= ValidUntilUtc ||
            issued < ValidFromUtc || issued >= ValidUntilUtc ||
            (RevokedBeforeUtc.HasValue && issued <= RevokedBeforeUtc.Value) ||
            _revokedGrantIds.Contains(grantId))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    private static HashSet<string> ParseRevokedGrantIds(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Array)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }

        HashSet<string> ids = new(StringComparer.Ordinal);
        string? previous = null;
        foreach (JsonElement child in element.EnumerateArray())
        {
            string current = StrictJson.RequireRunId(child);
            if (ids.Count >= MaximumRevokedGrantIds ||
                !ids.Add(current) ||
                (previous is not null &&
                 StringComparer.Ordinal.Compare(previous, current) >= 0))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            previous = current;
        }
        return ids;
    }

    internal static bool FixedEquals(string left, string right)
    {
        byte[] leftBytes = Encoding.ASCII.GetBytes(left);
        byte[] rightBytes = Encoding.ASCII.GetBytes(right);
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

    internal static void RequireP256Key(ECDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        ECParameters parameters = key.ExportParameters(includePrivateParameters: false);
        if (key.KeySize != 256 ||
            !string.Equals(
                parameters.Curve.Oid.Value,
                P256CurveOid,
                StringComparison.Ordinal))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }
}

internal sealed class OwnerApprovalTrustRootFileV1
{
    internal const int MaximumBytes = 16 * 1024;
    internal const string DirectoryName = "owner-approval-v1";
    internal const string TrustRootFileName = "trust-root.json";
    internal const string ClaimsDirectoryName = "consumed-grants";

    private readonly string _rootPath;

    private OwnerApprovalTrustRootFileV1(string rootPath)
    {
        _rootPath = Path.GetFullPath(rootPath);
    }

    internal string RootPath => _rootPath;

    internal string ClaimsPath => Path.Combine(_rootPath, ClaimsDirectoryName);

    internal static OwnerApprovalTrustRootFileV1 CreateProduction()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        string localAppData = Environment.GetFolderPath(
            Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        return new OwnerApprovalTrustRootFileV1(Path.Combine(
            localAppData,
            "WvacTest",
            DirectoryName));
    }

    internal static OwnerApprovalTrustRootFileV1 CreateForSelfTest(string rootPath) =>
        new(rootPath);

    internal OwnerApprovalTrustRootV1 Load()
    {
        using PinnedOwnerApprovalTrustRootV1 pinned = Pin();
        return pinned.Root;
    }

    internal PinnedOwnerApprovalTrustRootV1 Pin()
    {
        string trustPath = Path.Combine(_rootPath, TrustRootFileName);
        FileStream? stream = null;
        try
        {
            RequireLocalFixedStorage();
            PathGuard.RequireNoReparseComponents(_rootPath);
            ProtectedAcl.VerifyDirectory(_rootPath);
            stream = new FileStream(
                trustPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                4096,
                FileOptions.SequentialScan);
            PathGuard.RequireNoReparse(trustPath);
            ProtectedAcl.VerifyFile(trustPath);
            PinnedOwnerApprovalTrustRootV1 pinned = new(stream, MaximumBytes);
            stream = null;
            return pinned;
        }
        catch (OperatorException)
        {
            throw;
        }
        catch
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        finally
        {
            stream?.Dispose();
        }
    }

    internal void RequireLocalFixedStorage()
    {
        try
        {
            string? volumeRoot = Path.GetPathRoot(_rootPath);
            if (!Path.IsPathFullyQualified(_rootPath) ||
                string.IsNullOrWhiteSpace(volumeRoot) ||
                volumeRoot.Length != 3 ||
                volumeRoot[1] != ':' ||
                (volumeRoot[2] != '\\' && volumeRoot[2] != '/'))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            DriveInfo drive = new(volumeRoot);
            if (drive.DriveType != DriveType.Fixed ||
                (drive.DriveFormat != "NTFS" && drive.DriveFormat != "ReFS"))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
        }
        catch (OperatorException)
        {
            throw;
        }
        catch
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    internal static byte[] ReadBounded(string path, int maximumBytes)
    {
        using FileStream stream = new(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            4096,
            FileOptions.SequentialScan);
        return ReadBounded(stream, maximumBytes);
    }

    internal static byte[] ReadBounded(FileStream stream, int maximumBytes)
    {
        ArgumentNullException.ThrowIfNull(stream);
        stream.Position = 0;
        if (stream.Length <= 0 || stream.Length > maximumBytes)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        using MemoryStream buffer = new((int)stream.Length);
        stream.CopyTo(buffer);
        if (buffer.Length != stream.Length)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        return buffer.ToArray();
    }
}

internal sealed class PinnedOwnerApprovalTrustRootV1 : IDisposable
{
    private readonly FileStream _stream;
    private readonly int _maximumBytes;
    private int _disposed;

    internal PinnedOwnerApprovalTrustRootV1(FileStream stream, int maximumBytes)
    {
        _stream = stream ?? throw new ArgumentNullException(nameof(stream));
        _maximumBytes = maximumBytes;
        Root = ReadCurrent();
    }

    internal OwnerApprovalTrustRootV1 Root { get; }

    internal OwnerApprovalTrustRootV1 ReadCurrent()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            throw new ObjectDisposedException(nameof(PinnedOwnerApprovalTrustRootV1));
        }
        byte[] bytes = OwnerApprovalTrustRootFileV1.ReadBounded(
            _stream,
            _maximumBytes);
        try
        {
            return OwnerApprovalTrustRootV1.Parse(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _stream.Dispose();
        }
    }
}

internal enum OwnerApprovalTrustRootUpdateStatus
{
    Updated,
    BlockedByActiveLease,
}

internal static class OwnerApprovalTrustRootUpdaterV1
{
    private const uint MoveFileReplaceExisting = 0x1;
    private const uint MoveFileWriteThrough = 0x8;
    private const int ErrorSharingViolation = 32;
    private const int ErrorLockViolation = 33;
    private const int ErrorAccessDenied = 5;

    internal static OwnerApprovalTrustRootUpdateStatus TryUpdate(
        OwnerApprovalTrustRootFileV1 trustRootFile,
        byte[] candidateBytes,
        string expectedCurrentDocumentSha256)
    {
        ArgumentNullException.ThrowIfNull(trustRootFile);
        ArgumentNullException.ThrowIfNull(candidateBytes);
        if (candidateBytes.Length is <= 0 or > OwnerApprovalTrustRootFileV1.MaximumBytes ||
            !ContractPatterns.IsSha256(expectedCurrentDocumentSha256))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        byte[] canonicalCandidate;
        try
        {
            using JsonDocument document = StrictJson.Parse(candidateBytes);
            canonicalCandidate = StrictJson.Canonicalize(document.RootElement);
        }
        catch (OperatorException exception) when (
            exception.Reason is OperatorReason.InvalidRequest or
                OperatorReason.BindingMismatch)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        if (canonicalCandidate.Length is <= 0 or > OwnerApprovalTrustRootFileV1.MaximumBytes)
        {
            CryptographicOperations.ZeroMemory(canonicalCandidate);
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        OwnerApprovalTrustRootV1 candidate;
        try
        {
            candidate = OwnerApprovalTrustRootV1.Parse(canonicalCandidate);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(canonicalCandidate);
            throw;
        }
        string root = trustRootFile.RootPath;
        string trustPath = Path.Combine(
            root,
            OwnerApprovalTrustRootFileV1.TrustRootFileName);
        string lockPath = Path.Combine(root, "trust-root.update.lock");
        string tempPath = Path.Combine(
            root,
            "trust-root.update-" + Guid.NewGuid().ToString("N") + ".tmp");
        bool tempCreated = false;
        try
        {
            trustRootFile.RequireLocalFixedStorage();
            PathGuard.RequireNoReparseComponents(root);
            ProtectedAcl.VerifyDirectory(root);
            if (File.Exists(lockPath) || Directory.Exists(lockPath))
            {
                PathGuard.RequireNoReparse(lockPath);
            }
            using FileStream updateLock = new(
                lockPath,
                FileMode.OpenOrCreate,
                FileAccess.ReadWrite,
                FileShare.None,
                1,
                FileOptions.WriteThrough);
            PathGuard.RequireNoReparse(lockPath);
            ProtectedAcl.ProtectFile(lockPath);
            ProtectedAcl.VerifyFile(lockPath);

            OwnerApprovalTrustRootV1 current;
            using (PinnedOwnerApprovalTrustRootV1 pinned = trustRootFile.Pin())
            {
                current = pinned.Root;
                if (!OwnerApprovalTrustRootV1.FixedEquals(
                        current.TrustDocumentSha256,
                        expectedCurrentDocumentSha256) ||
                    !OwnerApprovalTrustRootV1.FixedEquals(
                        current.TrustRootId,
                        candidate.TrustRootId) ||
                    !OwnerApprovalTrustRootV1.FixedEquals(
                        current.VerificationKeyIdSha256,
                        candidate.VerificationKeyIdSha256) ||
                    candidate.Revision != checked(current.Revision + 1))
                {
                    throw new OperatorException(OperatorReason.ApprovalRequired);
                }
            }

            using (FileStream temp = new(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                4096,
                FileOptions.WriteThrough))
            {
                tempCreated = true;
                ProtectedAcl.ProtectFile(tempPath);
                temp.Write(canonicalCandidate);
                temp.Flush(flushToDisk: true);
            }
            PathGuard.RequireNoReparse(tempPath);
            ProtectedAcl.VerifyFile(tempPath);
            if (!MoveFileEx(
                    tempPath,
                    trustPath,
                    MoveFileReplaceExisting | MoveFileWriteThrough))
            {
                int error = Marshal.GetLastWin32Error();
                return IsBlockedByActiveLease(trustPath, error)
                    ? OwnerApprovalTrustRootUpdateStatus.BlockedByActiveLease
                    : throw new OperatorException(OperatorReason.StateUnavailable);
            }
            tempCreated = false;
            using PinnedOwnerApprovalTrustRootV1 readback = trustRootFile.Pin();
            if (!OwnerApprovalTrustRootV1.FixedEquals(
                    readback.Root.TrustDocumentSha256,
                    candidate.TrustDocumentSha256) ||
                readback.Root.Revision != candidate.Revision)
            {
                throw new OperatorException(OperatorReason.StateUnavailable);
            }
            return OwnerApprovalTrustRootUpdateStatus.Updated;
        }
        catch (OperatorException)
        {
            throw;
        }
        catch (IOException)
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
        catch (UnauthorizedAccessException)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        catch (ReceiptException)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonicalCandidate);
            if (tempCreated)
            {
                try
                {
                    PathGuard.RequireNoReparse(tempPath);
                    ProtectedAcl.VerifyFile(tempPath);
                    File.Delete(tempPath);
                }
                catch
                {
                }
            }
        }
    }

    [DllImport(
        "kernel32.dll",
        EntryPoint = "MoveFileExW",
        SetLastError = true,
        CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileEx(
        string existingFileName,
        string newFileName,
        uint flags);

    private static bool IsBlockedByActiveLease(string trustPath, int moveError)
    {
        if (moveError is ErrorSharingViolation or ErrorLockViolation)
        {
            return true;
        }
        if (moveError != ErrorAccessDenied)
        {
            return false;
        }
        try
        {
            using FileStream writeShareProbe = new(
                trustPath,
                FileMode.Open,
                FileAccess.Write,
                FileShare.ReadWrite | FileShare.Delete);
            return false;
        }
        catch (IOException exception)
        {
            int probeError = exception.HResult & 0xffff;
            return probeError is ErrorSharingViolation or ErrorLockViolation;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }
}

internal sealed class DetachedOwnerGrantVerifierV4
{
    internal const string EnvelopeSchema = "WVAC_DETACHED_OWNER_GRANT_ENVELOPE_V4";
    internal const string GrantSchema = "WVAC_DETACHED_OWNER_GRANT_V4";
    internal const string SignatureAlgorithm = "ecdsa-p256-sha256-p1363";
    internal const string Scope = "wvac-production-run-v1";
    internal const int MaximumEnvelopeBytes = OperatorContract.OwnerGrantEnvelopeMaximumBytes;
    internal static readonly TimeSpan MaximumLifetime = TimeSpan.FromMinutes(30);
    internal static readonly TimeSpan MaximumClockSkew = TimeSpan.FromMinutes(2);

    private readonly OwnerApprovalTrustRootV1 _trustRoot;
    private readonly IOwnerApprovalClock _clock;

    internal DetachedOwnerGrantVerifierV4(
        OwnerApprovalTrustRootV1 trustRoot,
        IOwnerApprovalClock? clock = null)
    {
        _trustRoot = trustRoot ?? throw new ArgumentNullException(nameof(trustRoot));
        _clock = clock ?? SystemOwnerApprovalClock.Instance;
    }

    internal static OwnerApprovalSigningRequestV4 ReadSigningRequest(
        byte[] envelopeBytes)
    {
        ArgumentNullException.ThrowIfNull(envelopeBytes);
        if (envelopeBytes.Length is <= 0 or > MaximumEnvelopeBytes)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
        byte[]? signature = null;
        try
        {
            using JsonDocument document = StrictJson.Parse(envelopeBytes);
            Dictionary<string, JsonElement> envelope = StrictJson.RequireObject(
                document.RootElement,
                "schema", "grant", "signatureAlgorithm",
                "verificationKeyIdSha256", "signatureBase64");
            StrictJson.RequireLiteral(envelope["schema"], EnvelopeSchema);
            StrictJson.RequireLiteral(
                envelope["signatureAlgorithm"], SignatureAlgorithm);
            _ = StrictJson.RequireSha256(envelope["verificationKeyIdSha256"]);
            signature = Convert.FromBase64String(
                StrictJson.RequireString(envelope["signatureBase64"], 128));
            if (signature.Length != 64)
            {
                throw new OperatorException(OperatorReason.InvalidRequest);
            }

            Dictionary<string, JsonElement> grant = RequireGrant(envelope["grant"]);
            _ = StrictJson.RequireRunId(grant["trustRootId"]);
            _ = StrictJson.RequireRunId(grant["grantId"]);
            string runId = StrictJson.RequireRunId(grant["runId"]);
            if (StrictJson.RequireInteger(grant["maxRuns"], 1, 1) != 1)
            {
                throw new OperatorException(OperatorReason.InvalidRequest);
            }
            DateTimeOffset issuedAt = OwnerApprovalTime.ParseUtc(grant["issuedAtUtc"]);
            DateTimeOffset expiresAt = OwnerApprovalTime.ParseUtc(grant["expiresAtUtc"]);
            OwnerApprovalTime.RequireGrantWindow(issuedAt, expiresAt, issuedAt);
            return OwnerApprovalSigningRequestV4.FromSignedGrant(
                runId,
                StrictJson.RequireSha256(grant["targetScopeSha256"]),
                StrictJson.RequireGitObject(grant["sourceCommit"]),
                StrictJson.RequireGitObject(grant["sourceTree"]),
                StrictJson.RequireGitObject(grant["observerSourceCommit"]),
                StrictJson.RequireGitObject(grant["observerSourceTree"]),
                StrictJson.RequireSha256(grant["pinSetSha256"]),
                StrictJson.RequireSha256(grant["preapprovalEvidenceSha256"]),
                StrictJson.RequireSha256(grant["proofOperationsSha256"]));
        }
        catch (FormatException)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
        finally
        {
            if (signature is not null)
            {
                CryptographicOperations.ZeroMemory(signature);
            }
        }
    }

    internal VerifiedDetachedOwnerGrantV4 Verify(
        byte[] envelopeBytes,
        DetachedOwnerGrantExpectationV4 expected)
    {
        ArgumentNullException.ThrowIfNull(envelopeBytes);
        ArgumentNullException.ThrowIfNull(expected);
        if (envelopeBytes.Length is <= 0 or > MaximumEnvelopeBytes)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        try
        {
            OwnerApprovalClockStamp verificationStamp = _clock.Capture();
            DateTimeOffset nowUtc = verificationStamp.WallUtc;
            using JsonDocument document = StrictJson.Parse(envelopeBytes);
            Dictionary<string, JsonElement> envelope = StrictJson.RequireObject(
                document.RootElement,
                "schema", "grant", "signatureAlgorithm",
                "verificationKeyIdSha256", "signatureBase64");
            StrictJson.RequireLiteral(envelope["schema"], EnvelopeSchema);
            StrictJson.RequireLiteral(
                envelope["signatureAlgorithm"], SignatureAlgorithm);
            if (!OwnerApprovalTrustRootV1.FixedEquals(
                    StrictJson.RequireSha256(
                        envelope["verificationKeyIdSha256"]),
                    _trustRoot.VerificationKeyIdSha256))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }

            Dictionary<string, JsonElement> grant = RequireGrant(envelope["grant"]);
            string trustRootId = StrictJson.RequireRunId(grant["trustRootId"]);
            if (!OwnerApprovalTrustRootV1.FixedEquals(
                    trustRootId,
                    _trustRoot.TrustRootId))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            string grantId = StrictJson.RequireRunId(grant["grantId"]);
            string runId = StrictJson.RequireRunId(grant["runId"]);
            string targetScope = StrictJson.RequireSha256(
                grant["targetScopeSha256"]);
            if (!OwnerApprovalTrustRootV1.FixedEquals(
                    targetScope,
                    ManifestV2.ComputeTargetScope(runId)))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            if (StrictJson.RequireInteger(grant["maxRuns"], 1, 1) != 1)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }

            DateTimeOffset issuedAt = OwnerApprovalTime.ParseUtc(
                grant["issuedAtUtc"]);
            DateTimeOffset expiresAt = OwnerApprovalTime.ParseUtc(
                grant["expiresAtUtc"]);
            OwnerApprovalTime.RequireGrantWindow(issuedAt, expiresAt, nowUtc);
            _trustRoot.RequireGrantAllowed(grantId, issuedAt, nowUtc);

            string sourceCommit = RequireGitObjectEqual(
                grant["sourceCommit"], expected.SourceCommit);
            string sourceTree = RequireGitObjectEqual(
                grant["sourceTree"], expected.SourceTree);
            string observerSourceCommit = RequireGitObjectEqual(
                grant["observerSourceCommit"], expected.ObserverSourceCommit);
            string observerSourceTree = RequireGitObjectEqual(
                grant["observerSourceTree"], expected.ObserverSourceTree);
            string pinSetSha256 = RequireSha256Equal(
                grant["pinSetSha256"], expected.PinSetSha256);
            string preapprovalEvidenceSha256 = RequireSha256Equal(
                grant["preapprovalEvidenceSha256"],
                expected.PreapprovalEvidenceSha256);
            string proofOperationsSha256 = RequireSha256Equal(
                grant["proofOperationsSha256"], expected.ProofOperationsSha256);
            DetachedOwnerGrantExpectationV4 verifiedExpectation = new(
                sourceCommit,
                sourceTree,
                observerSourceCommit,
                observerSourceTree,
                pinSetSha256,
                preapprovalEvidenceSha256,
                proofOperationsSha256);

            byte[] signature;
            try
            {
                signature = Convert.FromBase64String(
                    StrictJson.RequireString(envelope["signatureBase64"], 128));
            }
            catch (FormatException)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            byte[] canonical = StrictJson.Canonicalize(envelope["grant"]);
            try
            {
                using ECDsa key = _trustRoot.CreateVerificationKey();
                if (signature.Length != 64 ||
                    !key.VerifyData(
                        canonical,
                        signature,
                        HashAlgorithmName.SHA256,
                        DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                {
                    throw new OperatorException(OperatorReason.ApprovalRequired);
                }
                return VerifiedDetachedOwnerGrantV4.Create(
                    trustRootId,
                    _trustRoot.VerificationKeyIdSha256,
                    _trustRoot.Revision,
                    _trustRoot.TrustDocumentSha256,
                    grantId,
                    runId,
                    targetScope,
                    StrictJson.Sha256Hex(canonical),
                    issuedAt,
                    expiresAt,
                    verificationStamp,
                    verifiedExpectation);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(signature);
                CryptographicOperations.ZeroMemory(canonical);
            }
        }
        catch (OperatorException exception) when (
            exception.Reason is OperatorReason.InvalidRequest or
                OperatorReason.BindingMismatch)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        catch (CryptographicException)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    private static Dictionary<string, JsonElement> RequireGrant(JsonElement element)
    {
        Dictionary<string, JsonElement> grant = StrictJson.RequireObject(
            element,
            "schema", "scope", "trustRootId", "grantId", "runId",
            "issuedAtUtc", "expiresAtUtc", "maxRuns", "sourceCommit",
            "sourceTree", "observerSourceCommit", "observerSourceTree",
            "pinSetSha256", "preapprovalEvidenceSha256",
            "proofOperationsSha256", "targetScopeSha256");
        StrictJson.RequireLiteral(grant["schema"], GrantSchema);
        StrictJson.RequireLiteral(grant["scope"], Scope);
        return grant;
    }

    private static string RequireGitObjectEqual(JsonElement element, string expected)
    {
        string actual = StrictJson.RequireGitObject(element);
        if (!ContractPatterns.IsGitObject(expected) ||
            !OwnerApprovalTrustRootV1.FixedEquals(actual, expected))
        {
            throw new OperatorException(OperatorReason.BindingMismatch);
        }
        return actual;
    }

    private static string RequireSha256Equal(JsonElement element, string expected)
    {
        string actual = StrictJson.RequireSha256(element);
        if (!ContractPatterns.IsSha256(expected) ||
            !OwnerApprovalTrustRootV1.FixedEquals(actual, expected))
        {
            throw new OperatorException(OperatorReason.BindingMismatch);
        }
        return actual;
    }
}

internal static class DetachedOwnerGrantIssuerV4
{
    internal static byte[] Issue(
        DetachedOwnerGrantIssuanceV4 issuance,
        OwnerApprovalSigningRequestV4 signingRequest,
        OwnerApprovalTrustRootV1 trustRoot,
        ECDsa signingKey,
        DateTimeOffset signingTimeUtc)
    {
        ArgumentNullException.ThrowIfNull(issuance);
        ArgumentNullException.ThrowIfNull(signingRequest);
        if (!OwnerApprovalTrustRootV1.FixedEquals(
                issuance.RunId,
                signingRequest.RunId))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        return Issue(
            issuance,
            signingRequest.Expectation,
            trustRoot,
            signingKey,
            signingTimeUtc);
    }

    internal static byte[] Issue(
        DetachedOwnerGrantIssuanceV4 issuance,
        DetachedOwnerGrantExpectationV4 expected,
        OwnerApprovalTrustRootV1 trustRoot,
        ECDsa signingKey,
        DateTimeOffset signingTimeUtc)
    {
        ArgumentNullException.ThrowIfNull(issuance);
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(trustRoot);
        ArgumentNullException.ThrowIfNull(signingKey);
        if (!ContractPatterns.IsRunId(issuance.GrantId) ||
            !ContractPatterns.IsRunId(issuance.RunId))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        OwnerApprovalTime.RequireGrantWindow(
            issuance.IssuedAtUtc,
            issuance.ExpiresAtUtc,
            signingTimeUtc);
        trustRoot.RequireGrantAllowed(
            issuance.GrantId,
            issuance.IssuedAtUtc,
            signingTimeUtc);
        byte[] publicKey = signingKey.ExportSubjectPublicKeyInfo();
        try
        {
            OwnerApprovalTrustRootV1.RequireP256Key(signingKey);
            if (!OwnerApprovalTrustRootV1.FixedEquals(
                    StrictJson.Sha256Hex(publicKey),
                    trustRoot.VerificationKeyIdSha256))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }

            JsonElement grant = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["schema"] = DetachedOwnerGrantVerifierV4.GrantSchema,
                ["scope"] = DetachedOwnerGrantVerifierV4.Scope,
                ["trustRootId"] = trustRoot.TrustRootId,
                ["grantId"] = issuance.GrantId,
                ["runId"] = issuance.RunId,
                ["issuedAtUtc"] = OwnerApprovalTime.FormatUtc(
                    issuance.IssuedAtUtc),
                ["expiresAtUtc"] = OwnerApprovalTime.FormatUtc(
                    issuance.ExpiresAtUtc),
                ["maxRuns"] = 1,
                ["sourceCommit"] = RequireGitObject(expected.SourceCommit),
                ["sourceTree"] = RequireGitObject(expected.SourceTree),
                ["observerSourceCommit"] = RequireGitObject(
                    expected.ObserverSourceCommit),
                ["observerSourceTree"] = RequireGitObject(
                    expected.ObserverSourceTree),
                ["pinSetSha256"] = RequireSha256(expected.PinSetSha256),
                ["preapprovalEvidenceSha256"] = RequireSha256(
                    expected.PreapprovalEvidenceSha256),
                ["proofOperationsSha256"] = RequireSha256(
                    expected.ProofOperationsSha256),
                ["targetScopeSha256"] = ManifestV2.ComputeTargetScope(
                    issuance.RunId),
            });
            byte[] canonical = StrictJson.Canonicalize(grant);
            byte[] signature = signingKey.SignData(
                canonical,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            try
            {
                return StrictJson.Canonicalize(StrictJson.ToElement(
                    new Dictionary<string, object?>
                    {
                        ["schema"] = DetachedOwnerGrantVerifierV4.EnvelopeSchema,
                        ["grant"] = grant,
                        ["signatureAlgorithm"] =
                            DetachedOwnerGrantVerifierV4.SignatureAlgorithm,
                        ["verificationKeyIdSha256"] =
                            trustRoot.VerificationKeyIdSha256,
                        ["signatureBase64"] = Convert.ToBase64String(signature),
                    }));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(canonical);
                CryptographicOperations.ZeroMemory(signature);
            }
        }
        catch (CryptographicException)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicKey);
        }
    }

    private static string RequireGitObject(string value) =>
        ContractPatterns.IsGitObject(value)
            ? value
            : throw new OperatorException(OperatorReason.ApprovalRequired);

    private static string RequireSha256(string value) =>
        ContractPatterns.IsSha256(value)
            ? value
            : throw new OperatorException(OperatorReason.ApprovalRequired);
}

internal enum OwnerGrantClaimCrashPoint
{
    None,
    AfterCreate,
    AfterFlush,
}

internal enum OwnerGrantAuditStatus
{
    NotConsumed,
    ConsumedAudited,
    ConsumedOutcomeUnknown,
}

internal sealed record DurablyConsumedOwnerGrantV4(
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
    public override string ToString() => nameof(DurablyConsumedOwnerGrantV4);
}

internal interface IOwnerApprovalInitializationCommitterV4
{
    // This deliberately synchronous, one-method capability may commit only the
    // protected journal initialization or its authenticated recovery/cleanup.
    // It exposes no OS-mutation selector.
    void CommitProtectedJournalInitialization(
        DurablyConsumedOwnerGrantV4 consumedGrant);
}

internal sealed class OwnerApprovalProtectedJournalInitializationCommitterV4 :
    IOwnerApprovalInitializationCommitterV4,
    IDisposable
{
    private readonly ReceiptOperatorFacade _receiptAuthority;
    private readonly ManifestV2.ValidatedPreflightV2 _validatedPreflight;
    private readonly VerifiedDetachedOwnerGrantV4 _verifiedGrant;
    private byte[]? _privacyDigestKey;
    private int _state;

    internal OwnerApprovalProtectedJournalInitializationCommitterV4(
        ReceiptOperatorFacade receiptAuthority,
        ManifestV2.ValidatedPreflightV2 validatedPreflight,
        ReadOnlySpan<byte> privacyDigestKey,
        VerifiedDetachedOwnerGrantV4 verifiedGrant)
    {
        _receiptAuthority = receiptAuthority ??
            throw new ArgumentNullException(nameof(receiptAuthority));
        _validatedPreflight = validatedPreflight ??
            throw new ArgumentNullException(nameof(validatedPreflight));
        _verifiedGrant = verifiedGrant ??
            throw new ArgumentNullException(nameof(verifiedGrant));

        ManifestInput manifest;
        try
        {
            manifest = validatedPreflight.Materialize(verifiedGrant.RunId);
        }
        catch (ReceiptException)
        {
            throw new OperatorException(OperatorReason.BindingMismatch);
        }
        DetachedOwnerGrantExpectationV4 expected =
            verifiedGrant.VerifiedExpectation;
        if (!ManifestMatchesExpectation(manifest, expected) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                manifest.TargetScopeSha256, verifiedGrant.TargetScopeSha256) ||
            privacyDigestKey.Length != 32)
        {
            throw new OperatorException(OperatorReason.BindingMismatch);
        }
        _privacyDigestKey = privacyDigestKey.ToArray();
    }

    internal int CommitCount { get; private set; }

    public void CommitProtectedJournalInitialization(
        DurablyConsumedOwnerGrantV4 consumedGrant)
    {
        ArgumentNullException.ThrowIfNull(consumedGrant);
        if (Interlocked.CompareExchange(ref _state, 1, 0) != 0)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        try
        {
            byte[] key = _privacyDigestKey ??
                throw new OperatorException(OperatorReason.ApprovalRequired);
            DetachedOwnerGrantExpectationV4 expected =
                _verifiedGrant.VerifiedExpectation;
            if (!OwnerApprovalTrustRootV1.FixedEquals(
                    consumedGrant.GrantId, _verifiedGrant.GrantId) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumedGrant.RunId, _verifiedGrant.RunId) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumedGrant.TargetScopeSha256,
                    _verifiedGrant.TargetScopeSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumedGrant.GrantBindingSha256,
                    _verifiedGrant.BindingSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumedGrant.TrustRootId,
                    _verifiedGrant.TrustRootId) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumedGrant.VerificationKeyIdSha256,
                    _verifiedGrant.VerificationKeyIdSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumedGrant.SourceCommit, expected.SourceCommit) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumedGrant.SourceTree, expected.SourceTree) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumedGrant.ObserverSourceCommit,
                    expected.ObserverSourceCommit) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumedGrant.ObserverSourceTree,
                    expected.ObserverSourceTree) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumedGrant.PinSetSha256, expected.PinSetSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumedGrant.PreapprovalEvidenceSha256,
                    expected.PreapprovalEvidenceSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumedGrant.ProofOperationsSha256,
                    expected.ProofOperationsSha256))
            {
                throw new OperatorException(OperatorReason.BindingMismatch);
            }
            ConsumedGrantInitializationBindingV4 binding = new(
                consumedGrant.GrantId,
                consumedGrant.RunId,
                consumedGrant.TargetScopeSha256,
                consumedGrant.GrantBindingSha256,
                consumedGrant.ClaimSha256,
                consumedGrant.TrustRootId,
                consumedGrant.VerificationKeyIdSha256,
                consumedGrant.TrustRevision,
                consumedGrant.TrustDocumentSha256,
                consumedGrant.SourceCommit,
                consumedGrant.SourceTree,
                consumedGrant.ObserverSourceCommit,
                consumedGrant.ObserverSourceTree,
                consumedGrant.PinSetSha256,
                consumedGrant.PreapprovalEvidenceSha256,
                consumedGrant.ProofOperationsSha256);
            _ = _receiptAuthority.InitializeForConsumedGrantV4(
                _validatedPreflight,
                key,
                binding);
            CommitCount = 1;
        }
        finally
        {
            if (_privacyDigestKey is not null)
            {
                CryptographicOperations.ZeroMemory(_privacyDigestKey);
                _privacyDigestKey = null;
            }
            Interlocked.Exchange(ref _state, 2);
        }
    }

    public void Dispose()
    {
        if (Interlocked.CompareExchange(ref _state, 2, 0) == 0 &&
            _privacyDigestKey is not null)
        {
            CryptographicOperations.ZeroMemory(_privacyDigestKey);
            _privacyDigestKey = null;
        }
    }

    private static bool ManifestMatchesExpectation(
        ManifestInput manifest,
        DetachedOwnerGrantExpectationV4 expected)
    {
        try
        {
            JsonElement firstPin = manifest.PreflightEvidence
                .GetProperty("pinSamples")[0];
            return OwnerApprovalTrustRootV1.FixedEquals(
                    manifest.SourceCommit, expected.SourceCommit) &&
                OwnerApprovalTrustRootV1.FixedEquals(
                    manifest.SourceTree, expected.SourceTree) &&
                OwnerApprovalTrustRootV1.FixedEquals(
                    firstPin.GetProperty("observerSourceCommit").GetString()!,
                    expected.ObserverSourceCommit) &&
                OwnerApprovalTrustRootV1.FixedEquals(
                    firstPin.GetProperty("observerSourceTree").GetString()!,
                    expected.ObserverSourceTree) &&
                OwnerApprovalTrustRootV1.FixedEquals(
                    manifest.ApprovedPinSetSha256, expected.PinSetSha256) &&
                OwnerApprovalTrustRootV1.FixedEquals(
                    manifest.TrialMatrixSha256,
                    expected.ProofOperationsSha256);
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or KeyNotFoundException or
                IndexOutOfRangeException)
        {
            return false;
        }
    }
}

internal enum OwnerApprovalInitializationRecoveryOutcomeV4
{
    Recovered,
    Cleaned,
}

internal sealed class OwnerApprovalProtectedJournalInitializationRecoveryV4 :
    IOwnerApprovalInitializationCommitterV4
{
    private readonly ReceiptOperatorFacade _receiptAuthority;
    private readonly ManifestV2.ValidatedPreflightV2 _validatedPreflight;
    private readonly OwnerGrantConsumptionStoreV1 _consumptionStore;
    private VerifiedDetachedOwnerGrantV4? _preparedGrant;
    private DurablyConsumedOwnerGrantV4? _preparedConsumed;
    private int _commitState;

    internal OwnerApprovalProtectedJournalInitializationRecoveryV4(
        ReceiptOperatorFacade receiptAuthority,
        ManifestV2.ValidatedPreflightV2 validatedPreflight,
        OwnerGrantConsumptionStoreV1 consumptionStore)
    {
        _receiptAuthority = receiptAuthority ??
            throw new ArgumentNullException(nameof(receiptAuthority));
        _validatedPreflight = validatedPreflight ??
            throw new ArgumentNullException(nameof(validatedPreflight));
        _consumptionStore = consumptionStore ??
            throw new ArgumentNullException(nameof(consumptionStore));
    }

    internal OwnerApprovalInitializationRecoveryOutcomeV4 RecoverOrCleanup() =>
        RecoverOrCleanupCore(verifiedGrant: null);

    internal OwnerApprovalInitializationRecoveryOutcomeV4? AuthorizedOutcome { get; private set; }

    internal DurablyConsumedOwnerGrantV4 PrepareForAuthorizedRecovery(
        VerifiedDetachedOwnerGrantV4 verifiedGrant)
    {
        ArgumentNullException.ThrowIfNull(verifiedGrant);
        if (_preparedGrant is not null || _preparedConsumed is not null)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        DurablyConsumedOwnerGrantV4 consumed =
            ReadConsumedGrantForRecovery(verifiedGrant);
        _preparedGrant = verifiedGrant;
        _preparedConsumed = consumed;
        return consumed;
    }

    public void CommitProtectedJournalInitialization(
        DurablyConsumedOwnerGrantV4 consumedGrant)
    {
        ArgumentNullException.ThrowIfNull(consumedGrant);
        VerifiedDetachedOwnerGrantV4 verified = _preparedGrant ??
            throw new OperatorException(OperatorReason.ApprovalRequired);
        DurablyConsumedOwnerGrantV4 prepared = _preparedConsumed ??
            throw new OperatorException(OperatorReason.ApprovalRequired);
        if (Interlocked.CompareExchange(ref _commitState, 1, 0) != 0 ||
            prepared != consumedGrant)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        AuthorizedOutcome = RecoverOrCleanupCore(verified);
    }

    private DurablyConsumedOwnerGrantV4 ReadConsumedGrantForRecovery(
        VerifiedDetachedOwnerGrantV4 verifiedGrant)
    {
        string? stagingGrantId =
            _receiptAuthority.DiscoverInitializationStagingGrantIdV4();
        DurablyConsumedOwnerGrantV4 consumed;
        if (stagingGrantId is not null)
        {
            consumed = _consumptionStore.ReadConsumedGrantForInitialization(
                stagingGrantId);
        }
        else
        {
            string? cleanupGrantId =
                _receiptAuthority.DiscoverIncompleteInitializationCleanupGrantIdV4();
            if (cleanupGrantId is not null)
            {
                consumed = _consumptionStore.ReadConsumedGrantForInitialization(
                    cleanupGrantId);
            }
            else
            {
                ConsumedGrantInitializationBindingV4 binding =
                    _receiptAuthority.DiscoverIncompleteInitializationBindingV4();
                consumed = _consumptionStore.ReadConsumedGrantForInitialization(binding);
            }
        }
        OwnerGrantConsumptionStoreV1.RequireMatchesVerifiedGrant(
            consumed,
            verifiedGrant);
        return consumed;
    }

    private OwnerApprovalInitializationRecoveryOutcomeV4 RecoverOrCleanupCore(
        VerifiedDetachedOwnerGrantV4? verifiedGrant)
    {
        string? stagingGrantId =
            _receiptAuthority.DiscoverInitializationStagingGrantIdV4();
        if (stagingGrantId is not null)
        {
            DurablyConsumedOwnerGrantV4 stagedClaim =
                _consumptionStore.ReadConsumedGrantForInitialization(stagingGrantId);
            if (verifiedGrant is not null)
            {
                OwnerGrantConsumptionStoreV1.RequireMatchesVerifiedGrant(
                    stagedClaim,
                    verifiedGrant);
            }
            ConsumedGrantInitializationBindingV4 stagedBinding =
                ToInitializationBinding(stagedClaim);
            _receiptAuthority.CleanupInitializationStagingForConsumedGrantV4(
                _validatedPreflight,
                stagedBinding);
            return OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned;
        }

        string? cleanupGrantId =
            _receiptAuthority.DiscoverIncompleteInitializationCleanupGrantIdV4();
        if (cleanupGrantId is not null)
        {
            DurablyConsumedOwnerGrantV4 cleanupClaim =
                _consumptionStore.ReadConsumedGrantForInitialization(cleanupGrantId);
            if (verifiedGrant is not null)
            {
                OwnerGrantConsumptionStoreV1.RequireMatchesVerifiedGrant(
                    cleanupClaim,
                    verifiedGrant);
            }
            ConsumedGrantInitializationBindingV4 cleanupBinding =
                ToInitializationBinding(cleanupClaim);
            _receiptAuthority.CleanupInitializationForConsumedGrantV4(
                _validatedPreflight,
                cleanupBinding);
            return OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned;
        }

        ConsumedGrantInitializationBindingV4 binding =
            _receiptAuthority.DiscoverIncompleteInitializationBindingV4();
        DurablyConsumedOwnerGrantV4 consumed =
            _consumptionStore.ReadConsumedGrantForInitialization(binding);
        if (verifiedGrant is not null)
        {
            OwnerGrantConsumptionStoreV1.RequireMatchesVerifiedGrant(
                consumed,
                verifiedGrant);
        }
        try
        {
            _ = _receiptAuthority.RecoverInitializationForConsumedGrantV4(
                _validatedPreflight,
                binding);
            return OwnerApprovalInitializationRecoveryOutcomeV4.Recovered;
        }
        catch (ReceiptException exception) when (
            exception.Reason is Reason.RunNotFound or Reason.JournalInvalid or
                Reason.DpapiFailure or Reason.StorageFailure or
                Reason.UnsafeStorage)
        {
            _receiptAuthority.CleanupInitializationForConsumedGrantV4(
                _validatedPreflight,
                binding);
            return OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned;
        }
    }

    private static ConsumedGrantInitializationBindingV4 ToInitializationBinding(
        DurablyConsumedOwnerGrantV4 consumed) => new(
            consumed.GrantId,
            consumed.RunId,
            consumed.TargetScopeSha256,
            consumed.GrantBindingSha256,
            consumed.ClaimSha256,
            consumed.TrustRootId,
            consumed.VerificationKeyIdSha256,
            consumed.TrustRevision,
            consumed.TrustDocumentSha256,
            consumed.SourceCommit,
            consumed.SourceTree,
            consumed.ObserverSourceCommit,
            consumed.ObserverSourceTree,
            consumed.PinSetSha256,
            consumed.PreapprovalEvidenceSha256,
            consumed.ProofOperationsSha256);
}

internal sealed class ProductionOwnerApprovalAuthorityV4 : IApprovalAuthority
{
    private readonly OwnerApprovalTrustRootFileV1 _trustRootFile;
    private readonly IOwnerTrustAdmissionSourceV1 _admissionSource;
    private readonly IOwnerApprovalClock _clock;
    private readonly Action? _afterVerifyBeforeAuthorizationForSelfTest;
    private readonly Action? _afterAdmissionForSelfTest;
    private readonly Action? _beforeClaimForSelfTest;
    private readonly Action<OwnerApprovalInitializationLeaseV4>?
        _configureLeaseForSelfTest;

    private ProductionOwnerApprovalAuthorityV4(
        OwnerApprovalTrustRootFileV1 trustRootFile,
        IOwnerTrustAdmissionSourceV1 admissionSource,
        IOwnerApprovalClock clock,
        Action? afterVerifyBeforeAuthorizationForSelfTest = null,
        Action? afterAdmissionForSelfTest = null,
        Action? beforeClaimForSelfTest = null,
        Action<OwnerApprovalInitializationLeaseV4>? configureLeaseForSelfTest = null)
    {
        _trustRootFile = trustRootFile ??
            throw new ArgumentNullException(nameof(trustRootFile));
        _admissionSource = admissionSource ??
            throw new ArgumentNullException(nameof(admissionSource));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _afterVerifyBeforeAuthorizationForSelfTest =
            afterVerifyBeforeAuthorizationForSelfTest;
        _afterAdmissionForSelfTest = afterAdmissionForSelfTest;
        _beforeClaimForSelfTest = beforeClaimForSelfTest;
        _configureLeaseForSelfTest = configureLeaseForSelfTest;
    }

    internal static IApprovalAuthority CreateProduction(
        IOwnerTrustAdmissionSourceV1 admissionSource) =>
        new ProductionOwnerApprovalAuthorityV4(
            OwnerApprovalTrustRootFileV1.CreateProduction(),
            admissionSource,
            SystemOwnerApprovalClock.Instance);

    internal static IApprovalAuthority CreateForSelfTest(
        OwnerApprovalTrustRootFileV1 trustRootFile,
        IOwnerTrustAdmissionSourceV1 admissionSource,
        IOwnerApprovalClock clock,
        Action? afterVerifyBeforeAuthorizationForSelfTest = null,
        Action? afterAdmissionForSelfTest = null,
        Action? beforeClaimForSelfTest = null,
        Action<OwnerApprovalInitializationLeaseV4>? configureLeaseForSelfTest = null) =>
        new ProductionOwnerApprovalAuthorityV4(
            trustRootFile,
            admissionSource,
            clock,
            afterVerifyBeforeAuthorizationForSelfTest,
            afterAdmissionForSelfTest,
            beforeClaimForSelfTest,
            configureLeaseForSelfTest);

    public RecoverySnapshot InitializeOrRecover(
        ReceiptOperatorFacade receiptAuthority,
        ManifestV2.ValidatedPreflightV2 validatedPreflight,
        ReadOnlySpan<byte> privacyDigestKey,
        byte[] ownerGrantEnvelope)
    {
        ArgumentNullException.ThrowIfNull(receiptAuthority);
        ArgumentNullException.ThrowIfNull(validatedPreflight);
        ArgumentNullException.ThrowIfNull(ownerGrantEnvelope);
        if (privacyDigestKey.Length != 32)
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }

        OwnerApprovalSigningRequestV4 claimedRequest =
            DetachedOwnerGrantVerifierV4.ReadSigningRequest(ownerGrantEnvelope);
        OwnerApprovalSigningRequestV4 expectedRequest =
            OwnerApprovalSigningRequestV4.FromValidatedPreflight(
                validatedPreflight,
                claimedRequest.RunId,
                claimedRequest.PreapprovalEvidenceSha256);
        if (!claimedRequest.Matches(expectedRequest))
        {
            throw new OperatorException(OperatorReason.BindingMismatch);
        }

        OwnerApprovalTrustRootV1 trustRoot = _trustRootFile.Load();
        VerifiedDetachedOwnerGrantV4 verified =
            new DetachedOwnerGrantVerifierV4(trustRoot, _clock).Verify(
                ownerGrantEnvelope,
                expectedRequest.Expectation);
        _afterVerifyBeforeAuthorizationForSelfTest?.Invoke();
        using IOwnerTrustAdmissionLeaseV1 admissionLease =
            _admissionSource.AcquireSharedAdmissionLeaseAndRead();
        OwnerTrustAdmissionV1.RequireAdmitted(
            admissionLease.Snapshot,
            trustRoot);
        _afterAdmissionForSelfTest?.Invoke();
        OwnerGrantConsumptionStoreV1 consumptionStore = new(
            _trustRootFile,
            _clock);
        OwnerApprovalProtectedJournalInitializationRecoveryV4 recovery = new(
            receiptAuthority,
            validatedPreflight,
            consumptionStore);
        try
        {
            DurablyConsumedOwnerGrantV4 consumed =
                recovery.PrepareForAuthorizedRecovery(verified);
            using OwnerApprovalInitializationLeaseV4 recoveryLease =
                consumptionStore.Resume(verified, consumed);
            _configureLeaseForSelfTest?.Invoke(recoveryLease);
            recoveryLease.Redeem(recovery);
            if (recovery.AuthorizedOutcome ==
                OwnerApprovalInitializationRecoveryOutcomeV4.Recovered)
            {
                return receiptAuthority.Verify();
            }
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
        catch (ReceiptException exception) when (exception.Reason == Reason.RunNotFound)
        {
            // No incomplete V4 initialization exists. Only now may this signed
            // grant cross the irreversible single-use claim boundary.
        }

        _beforeClaimForSelfTest?.Invoke();
        using OwnerApprovalProtectedJournalInitializationCommitterV4 committer = new(
            receiptAuthority,
            validatedPreflight,
            privacyDigestKey,
            verified);
        using OwnerApprovalInitializationLeaseV4 lease =
            consumptionStore.Consume(verified);
        _configureLeaseForSelfTest?.Invoke(lease);
        lease.Redeem(committer);
        return receiptAuthority.Verify();
    }
}

internal readonly record struct OwnerApprovalClockStamp(
    DateTimeOffset WallUtc,
    long MonotonicTimestamp);

internal interface IOwnerApprovalClock
{
    OwnerApprovalClockStamp Capture();

    TimeSpan GetElapsedTime(long startingTimestamp, long endingTimestamp);
}

internal sealed class SystemOwnerApprovalClock : IOwnerApprovalClock
{
    internal static readonly SystemOwnerApprovalClock Instance = new();

    private SystemOwnerApprovalClock()
    {
    }

    public OwnerApprovalClockStamp Capture() => new(
        DateTimeOffset.UtcNow,
        System.Diagnostics.Stopwatch.GetTimestamp());

    public TimeSpan GetElapsedTime(long startingTimestamp, long endingTimestamp) =>
        System.Diagnostics.Stopwatch.GetElapsedTime(
            startingTimestamp,
            endingTimestamp);
}

internal sealed class OwnerApprovalInitializationLeaseV4 : IDisposable
{
    private readonly PinnedOwnerApprovalTrustRootV1 _pinnedTrustRoot;
    private readonly VerifiedDetachedOwnerGrantV4 _grant;
    private readonly DurablyConsumedOwnerGrantV4 _consumed;
    private readonly IOwnerApprovalClock _clock;
    private int _state;

    internal OwnerApprovalInitializationLeaseV4(
        PinnedOwnerApprovalTrustRootV1 pinnedTrustRoot,
        VerifiedDetachedOwnerGrantV4 grant,
        DurablyConsumedOwnerGrantV4 consumed,
        IOwnerApprovalClock clock)
    {
        _pinnedTrustRoot = pinnedTrustRoot;
        _grant = grant;
        _consumed = consumed;
        _clock = clock;
    }

    internal Action? BeforeInitializationForSelfTest { get; set; }

    internal void Redeem(IOwnerApprovalInitializationCommitterV4 committer)
    {
        ArgumentNullException.ThrowIfNull(committer);
        if (Interlocked.CompareExchange(ref _state, 1, 0) != 0)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        try
        {
            OwnerApprovalTrustRootV1 initial = _pinnedTrustRoot.Root;
            BeforeInitializationForSelfTest?.Invoke();
            OwnerApprovalTrustRootV1 current = _pinnedTrustRoot.ReadCurrent();
            DateTimeOffset now = OwnerApprovalTime.GetEffectiveNow(
                _clock,
                _grant.VerificationStamp);
            if (!OwnerApprovalTrustRootV1.FixedEquals(
                    initial.TrustDocumentSha256,
                    current.TrustDocumentSha256) ||
                initial.Revision != current.Revision ||
                now < _grant.IssuedAtUtc ||
                now >= _grant.ExpiresAtUtc)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            current.RequireGrantAllowed(
                _grant.GrantId,
                _grant.IssuedAtUtc,
                now);
            // Authorization linearizes here: the fresh trust/time checks are
            // immediately followed by the synchronous protected-journal call.
            committer.CommitProtectedJournalInitialization(_consumed);
        }
        finally
        {
            _pinnedTrustRoot.Dispose();
            Interlocked.Exchange(ref _state, 2);
        }
    }

    public void Dispose()
    {
        if (Interlocked.CompareExchange(ref _state, 2, 0) == 0)
        {
            _pinnedTrustRoot.Dispose();
        }
    }
}

internal sealed class OwnerGrantConsumptionStoreV1
{
    internal const string ClaimSchema = "WVAC_OWNER_GRANT_CONSUMPTION_V1";
    internal const int MaximumClaimBytes = 4096;

    private readonly OwnerApprovalTrustRootFileV1 _trustRootFile;
    private readonly IOwnerApprovalClock _clock;

    internal OwnerGrantConsumptionStoreV1(
        OwnerApprovalTrustRootFileV1 trustRootFile,
        IOwnerApprovalClock? clock = null)
    {
        _trustRootFile = trustRootFile ??
            throw new ArgumentNullException(nameof(trustRootFile));
        _clock = clock ?? SystemOwnerApprovalClock.Instance;
    }

    internal OwnerGrantClaimCrashPoint CrashPoint { get; set; }

    internal Action? AfterClaimFlushedForSelfTest { get; set; }

    internal Action? AfterClaimCreatedForSelfTest { get; set; }

    internal OwnerApprovalInitializationLeaseV4 Consume(
        VerifiedDetachedOwnerGrantV4 grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        DateTimeOffset now = OwnerApprovalTime.GetEffectiveNow(
            _clock,
            grant.VerificationStamp);
        if (now < grant.IssuedAtUtc || now >= grant.ExpiresAtUtc ||
            !grant.TryBeginConsume())
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }

        PinnedOwnerApprovalTrustRootV1? pinnedTrustRoot = _trustRootFile.Pin();
        OwnerApprovalTrustRootV1 trustRoot = pinnedTrustRoot.Root;
        try
        {
            if (!OwnerApprovalTrustRootV1.FixedEquals(
                    trustRoot.TrustRootId, grant.TrustRootId) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    trustRoot.VerificationKeyIdSha256,
                    grant.VerificationKeyIdSha256) ||
                trustRoot.Revision != grant.TrustRevision ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    trustRoot.TrustDocumentSha256,
                    grant.TrustDocumentSha256))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            trustRoot.RequireGrantAllowed(grant.GrantId, grant.IssuedAtUtc, now);
        }
        catch
        {
            pinnedTrustRoot.Dispose();
            throw;
        }

        string claimsPath = _trustRootFile.ClaimsPath;
        string claimPath = Path.Combine(claimsPath, grant.GrantId + ".claim.json");
        bool created = false;
        byte[]? claimPayload = null;
        byte[] canonical;
        try
        {
            claimPayload = StrictJson.Canonicalize(ClaimElement(
                grant.TrustRootId,
                grant.VerificationKeyIdSha256,
                trustRoot.Revision,
                trustRoot.TrustDocumentSha256,
                grant.GrantId,
                grant.RunId,
                grant.TargetScopeSha256,
                grant.BindingSha256,
                grant.VerifiedExpectation,
                grant.IssuedAtUtc,
                grant.ExpiresAtUtc,
                now,
                claimSha256: null));
            string claimSha256 = StrictJson.Sha256Hex(claimPayload);
            canonical = StrictJson.Canonicalize(ClaimElement(
                grant.TrustRootId,
                grant.VerificationKeyIdSha256,
                trustRoot.Revision,
                trustRoot.TrustDocumentSha256,
                grant.GrantId,
                grant.RunId,
                grant.TargetScopeSha256,
                grant.BindingSha256,
                grant.VerifiedExpectation,
                grant.IssuedAtUtc,
                grant.ExpiresAtUtc,
                now,
                claimSha256));
        }
        catch
        {
            pinnedTrustRoot.Dispose();
            throw;
        }
        try
        {
            PathGuard.RequireNoReparseComponents(claimsPath);
            ProtectedAcl.VerifyDirectory(claimsPath);
            if (File.Exists(claimPath) || Directory.Exists(claimPath))
            {
                PathGuard.RequireNoReparse(claimPath);
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            using (FileStream stream = new(
                claimPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                4096,
                FileOptions.WriteThrough))
            {
                created = true;
                AfterClaimCreatedForSelfTest?.Invoke();
                if (CrashPoint == OwnerGrantClaimCrashPoint.AfterCreate)
                {
                    CrashPoint = OwnerGrantClaimCrashPoint.None;
                    throw new OperatorException(OperatorReason.StateUnavailable);
                }
                ProtectedAcl.ProtectFile(claimPath);
                stream.Write(canonical);
                stream.Flush(flushToDisk: true);
                if (CrashPoint == OwnerGrantClaimCrashPoint.AfterFlush)
                {
                    CrashPoint = OwnerGrantClaimCrashPoint.None;
                    throw new OperatorException(OperatorReason.StateUnavailable);
                }
            }
            AfterClaimFlushedForSelfTest?.Invoke();
            PathGuard.RequireNoReparse(claimPath);
            ProtectedAcl.VerifyFile(claimPath);
            OwnerApprovalTrustRootV1 finalTrustRoot = pinnedTrustRoot.ReadCurrent();
            if (!OwnerApprovalTrustRootV1.FixedEquals(
                    finalTrustRoot.TrustDocumentSha256,
                    trustRoot.TrustDocumentSha256) ||
                finalTrustRoot.Revision != trustRoot.Revision)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            DateTimeOffset afterClaim = OwnerApprovalTime.GetEffectiveNow(
                _clock,
                grant.VerificationStamp);
            if (afterClaim < grant.IssuedAtUtc || afterClaim >= grant.ExpiresAtUtc)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            finalTrustRoot.RequireGrantAllowed(
                grant.GrantId,
                grant.IssuedAtUtc,
                afterClaim);
            DurablyConsumedOwnerGrantV4 consumed = new(
                grant.GrantId,
                grant.RunId,
                grant.TargetScopeSha256,
                grant.BindingSha256,
                StrictJson.Sha256Hex(claimPayload),
                grant.TrustRootId,
                grant.VerificationKeyIdSha256,
                trustRoot.Revision,
                trustRoot.TrustDocumentSha256,
                grant.VerifiedExpectation.SourceCommit,
                grant.VerifiedExpectation.SourceTree,
                grant.VerifiedExpectation.ObserverSourceCommit,
                grant.VerifiedExpectation.ObserverSourceTree,
                grant.VerifiedExpectation.PinSetSha256,
                grant.VerifiedExpectation.PreapprovalEvidenceSha256,
                grant.VerifiedExpectation.ProofOperationsSha256);
            OwnerApprovalInitializationLeaseV4 lease = new(
                pinnedTrustRoot,
                grant,
                consumed,
                _clock);
            pinnedTrustRoot = null;
            return lease;
        }
        catch (IOException)
        {
            if (!created && File.Exists(claimPath))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
        catch (UnauthorizedAccessException)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        catch (ReceiptException)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
            if (claimPayload is not null)
            {
                CryptographicOperations.ZeroMemory(claimPayload);
            }
            pinnedTrustRoot?.Dispose();
        }
    }

    internal OwnerApprovalInitializationLeaseV4 Resume(
        VerifiedDetachedOwnerGrantV4 grant,
        DurablyConsumedOwnerGrantV4 consumed)
    {
        ArgumentNullException.ThrowIfNull(grant);
        ArgumentNullException.ThrowIfNull(consumed);
        RequireMatchesVerifiedGrant(consumed, grant);
        DurablyConsumedOwnerGrantV4 current =
            ReadAuditedConsumedGrant(grant.GrantId);
        if (current != consumed)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        DateTimeOffset now = OwnerApprovalTime.GetEffectiveNow(
            _clock,
            grant.VerificationStamp);
        if (now < grant.IssuedAtUtc || now >= grant.ExpiresAtUtc ||
            !grant.TryBeginConsume())
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }

        PinnedOwnerApprovalTrustRootV1? pinnedTrustRoot = _trustRootFile.Pin();
        try
        {
            OwnerApprovalTrustRootV1 trustRoot = pinnedTrustRoot.Root;
            if (!OwnerApprovalTrustRootV1.FixedEquals(
                    trustRoot.TrustRootId, grant.TrustRootId) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    trustRoot.VerificationKeyIdSha256,
                    grant.VerificationKeyIdSha256) ||
                trustRoot.Revision != grant.TrustRevision ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    trustRoot.TrustDocumentSha256,
                    grant.TrustDocumentSha256))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            trustRoot.RequireGrantAllowed(grant.GrantId, grant.IssuedAtUtc, now);
            OwnerApprovalInitializationLeaseV4 lease = new(
                pinnedTrustRoot,
                grant,
                consumed,
                _clock);
            pinnedTrustRoot = null;
            return lease;
        }
        finally
        {
            pinnedTrustRoot?.Dispose();
        }
    }

    internal static void RequireMatchesVerifiedGrant(
        DurablyConsumedOwnerGrantV4 consumed,
        VerifiedDetachedOwnerGrantV4 verified)
    {
        DetachedOwnerGrantExpectationV4 expected = verified.VerifiedExpectation;
        if (consumed.TrustRevision != verified.TrustRevision ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                consumed.TrustDocumentSha256, verified.TrustDocumentSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(consumed.GrantId, verified.GrantId) ||
            !OwnerApprovalTrustRootV1.FixedEquals(consumed.RunId, verified.RunId) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                consumed.TargetScopeSha256, verified.TargetScopeSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                consumed.GrantBindingSha256, verified.BindingSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                consumed.TrustRootId, verified.TrustRootId) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                consumed.VerificationKeyIdSha256,
                verified.VerificationKeyIdSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                consumed.SourceCommit, expected.SourceCommit) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                consumed.SourceTree, expected.SourceTree) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                consumed.ObserverSourceCommit, expected.ObserverSourceCommit) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                consumed.ObserverSourceTree, expected.ObserverSourceTree) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                consumed.PinSetSha256, expected.PinSetSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                consumed.PreapprovalEvidenceSha256,
                expected.PreapprovalEvidenceSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                consumed.ProofOperationsSha256,
                expected.ProofOperationsSha256))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    internal OwnerGrantAuditStatus ReadAuditStatus(string grantId)
    {
        if (!ContractPatterns.IsRunId(grantId))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        string claimPath = Path.Combine(
            _trustRootFile.ClaimsPath,
            grantId + ".claim.json");
        try
        {
            _trustRootFile.RequireLocalFixedStorage();
            PathGuard.RequireNoReparseComponents(_trustRootFile.ClaimsPath);
            ProtectedAcl.VerifyDirectory(_trustRootFile.ClaimsPath);
            if (!ExactClaimEntryExists(claimPath))
            {
                return OwnerGrantAuditStatus.NotConsumed;
            }
            _ = ReadAuditedConsumedGrant(grantId);
            return OwnerGrantAuditStatus.ConsumedAudited;
        }
        catch
        {
            // Existence is the replay barrier. A malformed or torn claim is a
            // burned grant with an explicitly unknown audit outcome, never an
            // absent claim that can be tried again.
            return OwnerGrantAuditStatus.ConsumedOutcomeUnknown;
        }
    }

    internal DurablyConsumedOwnerGrantV4 ReadConsumedGrantForInitialization(
        ConsumedGrantInitializationBindingV4 binding)
    {
        ArgumentNullException.ThrowIfNull(binding);
        try
        {
            DurablyConsumedOwnerGrantV4 consumed =
                ReadAuditedConsumedGrant(binding.GrantId);
            if (consumed.TrustRevision != binding.TrustRevision ||
                !OwnerApprovalTrustRootV1.FixedEquals(consumed.GrantId, binding.GrantId) ||
                !OwnerApprovalTrustRootV1.FixedEquals(consumed.RunId, binding.RunId) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumed.TargetScopeSha256, binding.TargetScopeSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumed.GrantBindingSha256, binding.GrantBindingSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumed.ClaimSha256, binding.ClaimSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumed.TrustRootId, binding.TrustRootId) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumed.VerificationKeyIdSha256,
                    binding.VerificationKeyIdSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumed.TrustDocumentSha256,
                    binding.TrustDocumentSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumed.SourceCommit, binding.SourceCommit) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumed.SourceTree, binding.SourceTree) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumed.ObserverSourceCommit,
                    binding.ObserverSourceCommit) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumed.ObserverSourceTree,
                    binding.ObserverSourceTree) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumed.PinSetSha256, binding.PinSetSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumed.PreapprovalEvidenceSha256,
                    binding.PreapprovalEvidenceSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    consumed.ProofOperationsSha256,
                    binding.ProofOperationsSha256))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            return consumed;
        }
        catch
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    internal DurablyConsumedOwnerGrantV4 ReadConsumedGrantForInitialization(
        string grantId)
    {
        try
        {
            return ReadAuditedConsumedGrant(grantId);
        }
        catch
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    private DurablyConsumedOwnerGrantV4 ReadAuditedConsumedGrant(string grantId)
    {
        if (!ContractPatterns.IsRunId(grantId))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        string claimPath = Path.Combine(
            _trustRootFile.ClaimsPath,
            grantId + ".claim.json");
        _trustRootFile.RequireLocalFixedStorage();
        PathGuard.RequireNoReparseComponents(_trustRootFile.ClaimsPath);
        ProtectedAcl.VerifyDirectory(_trustRootFile.ClaimsPath);
        if (!ExactClaimEntryExists(claimPath))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        PathGuard.RequireNoReparse(claimPath);
        ProtectedAcl.VerifyFile(claimPath);
        byte[] bytes = OwnerApprovalTrustRootFileV1.ReadBounded(
            claimPath,
            MaximumClaimBytes);
        byte[]? canonical = null;
        byte[]? payload = null;
        try
        {
            using JsonDocument document = StrictJson.Parse(bytes);
            canonical = StrictJson.Canonicalize(document.RootElement);
            if (!bytes.AsSpan().SequenceEqual(canonical))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                document.RootElement,
                "schema", "trustRootId", "verificationKeyIdSha256",
                "trustRevision", "trustDocumentSha256", "grantId", "runId",
                "targetScopeSha256", "grantBindingSha256", "issuedAtUtc",
                "sourceCommit", "sourceTree", "observerSourceCommit",
                "observerSourceTree", "pinSetSha256",
                "preapprovalEvidenceSha256", "proofOperationsSha256",
                "expiresAtUtc", "consumedAtUtc", "claimSha256");
            StrictJson.RequireLiteral(value["schema"], ClaimSchema);
            string parsedGrantId = StrictJson.RequireRunId(value["grantId"]);
            string trustRootId = StrictJson.RequireRunId(value["trustRootId"]);
            string verificationKeyIdSha256 =
                StrictJson.RequireSha256(value["verificationKeyIdSha256"]);
            int trustRevision = StrictJson.RequireInteger(
                value["trustRevision"], 1, int.MaxValue);
            string trustDocumentSha256 =
                StrictJson.RequireSha256(value["trustDocumentSha256"]);
            string runId = StrictJson.RequireRunId(value["runId"]);
            string targetScopeSha256 =
                StrictJson.RequireSha256(value["targetScopeSha256"]);
            string grantBindingSha256 =
                StrictJson.RequireSha256(value["grantBindingSha256"]);
            DetachedOwnerGrantExpectationV4 expectation = new(
                StrictJson.RequireGitObject(value["sourceCommit"]),
                StrictJson.RequireGitObject(value["sourceTree"]),
                StrictJson.RequireGitObject(value["observerSourceCommit"]),
                StrictJson.RequireGitObject(value["observerSourceTree"]),
                StrictJson.RequireSha256(value["pinSetSha256"]),
                StrictJson.RequireSha256(value["preapprovalEvidenceSha256"]),
                StrictJson.RequireSha256(value["proofOperationsSha256"]));
            DateTimeOffset issued = OwnerApprovalTime.ParseUtc(value["issuedAtUtc"]);
            DateTimeOffset expires = OwnerApprovalTime.ParseUtc(value["expiresAtUtc"]);
            DateTimeOffset consumedAt = OwnerApprovalTime.ParseUtc(value["consumedAtUtc"]);
            string claimSha256 = StrictJson.RequireSha256(value["claimSha256"]);
            if (!OwnerApprovalTrustRootV1.FixedEquals(parsedGrantId, grantId) ||
                issued >= expires || consumedAt < issued || consumedAt >= expires)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            payload = StrictJson.Canonicalize(ClaimElement(
                trustRootId,
                verificationKeyIdSha256,
                trustRevision,
                trustDocumentSha256,
                parsedGrantId,
                runId,
                targetScopeSha256,
                grantBindingSha256,
                expectation,
                issued,
                expires,
                consumedAt,
                claimSha256: null));
            if (!OwnerApprovalTrustRootV1.FixedEquals(
                    StrictJson.Sha256Hex(payload), claimSha256))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            return new DurablyConsumedOwnerGrantV4(
                parsedGrantId,
                runId,
                targetScopeSha256,
                grantBindingSha256,
                claimSha256,
                trustRootId,
                verificationKeyIdSha256,
                trustRevision,
                trustDocumentSha256,
                expectation.SourceCommit,
                expectation.SourceTree,
                expectation.ObserverSourceCommit,
                expectation.ObserverSourceTree,
                expectation.PinSetSha256,
                expectation.PreapprovalEvidenceSha256,
                expectation.ProofOperationsSha256);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            if (canonical is not null)
            {
                CryptographicOperations.ZeroMemory(canonical);
            }
            if (payload is not null)
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }
    }

    private static JsonElement ClaimElement(
        string trustRootId,
        string verificationKeyIdSha256,
        int trustRevision,
        string trustDocumentSha256,
        string grantId,
        string runId,
        string targetScopeSha256,
        string grantBindingSha256,
        DetachedOwnerGrantExpectationV4 expectation,
        DateTimeOffset issuedAtUtc,
        DateTimeOffset expiresAtUtc,
        DateTimeOffset consumedAtUtc,
        string? claimSha256)
    {
        Dictionary<string, object?> value = new(StringComparer.Ordinal)
        {
            ["schema"] = ClaimSchema,
            ["trustRootId"] = trustRootId,
            ["verificationKeyIdSha256"] = verificationKeyIdSha256,
            ["trustRevision"] = trustRevision,
            ["trustDocumentSha256"] = trustDocumentSha256,
            ["grantId"] = grantId,
            ["runId"] = runId,
            ["targetScopeSha256"] = targetScopeSha256,
            ["grantBindingSha256"] = grantBindingSha256,
            ["sourceCommit"] = expectation.SourceCommit,
            ["sourceTree"] = expectation.SourceTree,
            ["observerSourceCommit"] = expectation.ObserverSourceCommit,
            ["observerSourceTree"] = expectation.ObserverSourceTree,
            ["pinSetSha256"] = expectation.PinSetSha256,
            ["preapprovalEvidenceSha256"] = expectation.PreapprovalEvidenceSha256,
            ["proofOperationsSha256"] = expectation.ProofOperationsSha256,
            ["issuedAtUtc"] = OwnerApprovalTime.FormatUtc(issuedAtUtc),
            ["expiresAtUtc"] = OwnerApprovalTime.FormatUtc(expiresAtUtc),
            ["consumedAtUtc"] = OwnerApprovalTime.FormatUtc(consumedAtUtc),
        };
        if (claimSha256 is not null)
        {
            value["claimSha256"] = claimSha256;
        }
        return StrictJson.ToElement(value);
    }

    private bool ExactClaimEntryExists(string claimPath)
    {
        string leaf = Path.GetFileName(claimPath);
        return Directory.EnumerateFileSystemEntries(
                _trustRootFile.ClaimsPath,
                leaf,
                new EnumerationOptions
                {
                    AttributesToSkip = 0,
                    IgnoreInaccessible = false,
                        MatchCasing = MatchCasing.PlatformDefault,
                    RecurseSubdirectories = false,
                    ReturnSpecialDirectories = false,
                })
            .Any(entry => string.Equals(
                Path.GetFileName(entry),
                leaf,
                StringComparison.OrdinalIgnoreCase));
    }
}

internal static class OwnerApprovalTime
{
    internal static DateTimeOffset GetEffectiveNow(
        IOwnerApprovalClock clock,
        OwnerApprovalClockStamp baseline)
    {
        ArgumentNullException.ThrowIfNull(clock);
        OwnerApprovalClockStamp current = clock.Capture();
        if (current.MonotonicTimestamp < baseline.MonotonicTimestamp)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        TimeSpan elapsed;
        try
        {
            elapsed = clock.GetElapsedTime(
                baseline.MonotonicTimestamp,
                current.MonotonicTimestamp);
        }
        catch
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        if (elapsed < TimeSpan.Zero ||
            elapsed > DetachedOwnerGrantVerifierV4.MaximumLifetime +
                DetachedOwnerGrantVerifierV4.MaximumClockSkew)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        DateTimeOffset monotonicFloor;
        try
        {
            monotonicFloor = baseline.WallUtc.ToUniversalTime().Add(elapsed);
        }
        catch (ArgumentOutOfRangeException)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        DateTimeOffset wall = current.WallUtc.ToUniversalTime();
        return wall >= monotonicFloor ? wall : monotonicFloor;
    }

    internal static DateTimeOffset ParseUtc(JsonElement element)
    {
        string value = StrictJson.RequireString(element, 32);
        if (!DateTimeOffset.TryParseExact(
                value,
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out DateTimeOffset parsed))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        return parsed;
    }

    internal static string FormatUtc(DateTimeOffset value) =>
        value.ToUniversalTime().ToString(
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture);

    internal static void RequireGrantWindow(
        DateTimeOffset issuedAtUtc,
        DateTimeOffset expiresAtUtc,
        DateTimeOffset nowUtc)
    {
        DateTimeOffset issued = issuedAtUtc.ToUniversalTime();
        DateTimeOffset expires = expiresAtUtc.ToUniversalTime();
        DateTimeOffset now = nowUtc.ToUniversalTime();
        if (expires <= issued ||
            expires - issued > DetachedOwnerGrantVerifierV4.MaximumLifetime ||
            issued > now + DetachedOwnerGrantVerifierV4.MaximumClockSkew ||
            expires <= now)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }
}
