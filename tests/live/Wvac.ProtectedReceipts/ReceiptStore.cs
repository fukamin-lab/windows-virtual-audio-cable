using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Wvac.ProtectedReceipts;

internal enum AtomicWriteCrashPoint
{
    None,
    BeforeTempCreate,
    AfterTempFlush,
    AfterAtomicRename,
    BeforeCommitTempCreate,
    AfterCommitTempFlush,
    AfterCommitAtomicRename,
}

internal enum AtomicRecordRole
{
    General,
    AppendIntent,
    AppendCommit,
}

internal enum AtomicAssetCrashPoint
{
    None,
    BeforeTempCreate,
    AfterTempFlush,
    AfterAtomicRename,
    BeforeDelete,
    AfterDelete,
}

internal enum AtomicPackageCrashPoint
{
    None,
    AfterFirstFileFlush,
    AfterInitialPackageComplete,
    AfterDurableSelectorAppend,
    AfterCustodyConfirmation,
    AfterDeleteTombstoneRename,
    AfterFirstDelete,
}

internal enum PackageCommitInjectionPoint
{
    BeforeSelectorAppend,
    AfterSelectorAppend,
}

internal enum SealedCleanupCrashPoint
{
    None,
    AfterIntent,
    AfterRootTombstoneRename,
    AfterJournalDeletion,
}

internal enum IncompleteInitializationCleanupCrashPoint
{
    None,
    AfterRootTombstoneRename,
    AfterRunDeletion,
    AfterIntentDeletion,
}

internal enum InitializationIntentCrashPointV4
{
    None,
    AfterStagingDirectoryCreate,
    BeforeTempCreate,
    AfterTempFlush,
    AfterAtomicRename,
    AfterStagingRename,
    AfterManifestCreate,
    AfterManifestFlush,
}

internal sealed record StoreOutcome(JournalState State, bool Mutated);

internal sealed class ReceiptStore
{
    private sealed record CleanupIntent(
        string RunId,
        string RootBindingSha256,
        PrivacySafeFinalEvidence FinalEvidence);

    private sealed record InitializationIntentV4(
        ConsumedGrantInitializationBindingV4 Binding,
        string ManifestSha256);

    private const string RootLockName = "manual.lock";
    private const string RunLockName = "run.lock";
    private const string RunMarkerName = "run.v1";
    private const string ManifestName = "manifest.v1.json";
    private const string KeyName = "key.dpapi";
    private const string RecordsName = "records";
    private const string AssetsName = "assets";
    private const string DigestKeyAssetName = "digest-key.dpapi";
    private const string DigestKeyStagingName = "digest-key.dpapi.tmp";
    private const string SelectorAssetName = "endpoint-selector.v1.json";
    private const string PackageAssetName = "package";
    private const string PackageStagingName = "package.tmp";
    private const string PackageDeleteTombstoneName = "package.delete-v2";
    private const string CleanupIntentName = "cleanup-intent.v2.json";
    private const string CleanupIntentSchema = "WVAC_PROTECTED_SEALED_CLEANUP_INTENT_V2";
    private const string RootCleanupTombstoneSuffix = ".cleanup-v2";
    private const string IncompleteInitializationTombstoneSuffix = ".init-cleanup-v2";
    private const string IncompleteInitializationTombstoneSuffixV4 =
        ".init-cleanup-v4";
    private const string InitializationStagingSuffixV4 =
        ".init-staging-v4-";
    private const string InitializationIntentV4Name = "initialization-intent.v4.dpapi";
    private const string InitializationIntentTempV4Name =
        "initialization-intent.v4.dpapi.tmp";
    private const string InitializationIntentV4Schema =
        "WVAC_PROTECTED_INITIALIZATION_INTENT_V4";
    private const string AppendIntentKind = "append-intent";
    private const string AppendCommitKind = "append-commit";
    private const int DigestKeyPlaintextBytes = 32;
    private const int ProtectedAssetMaximumBytes = 16 * 1024;
    private const int EndpointSelectorMaximumBytes = 2 * 1024;
    private const int SignedPackageFileMaximumBytes = 16 * 1024 * 1024;
    private const int CleanupIntentMaximumBytes = 8 * 1024;
    private const int InitializationIntentV4MaximumBytes = 16 * 1024;
    private const string AppendIntentEvidenceDomain = "WVAC_PROTECTED_APPEND_REJECTION_EVIDENCE_V1\0";
    private static readonly string[] PackageAssetFileNames = ["VirtualAudioCable.inf", "wvac.sys", "wvac.cat"];
    private readonly string _root;
    private readonly bool _production;
    private readonly object _packageLeaseAuthority = new();
    private Action? _afterSignedPackageDeleteForSelfTest;

    internal ReceiptStore(string root, bool production)
    {
        _root = Path.GetFullPath(root);
        _production = production;
    }

    internal AtomicWriteCrashPoint CrashPoint { get; set; }

    internal AtomicAssetCrashPoint AssetCrashPoint { get; set; }

    internal AtomicPackageCrashPoint PackageCrashPoint { get; set; }

    internal void SetAfterSignedPackageDeleteForSelfTest(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        if (_production)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        _afterSignedPackageDeleteForSelfTest = action;
    }

    internal Action<PackageCommitInjectionPoint, string, string, string>? PackageCommitInjection
    {
        get;
        set;
    }

    internal SealedCleanupCrashPoint CleanupCrashPoint { get; set; }

    internal IncompleteInitializationCleanupCrashPoint IncompleteInitializationCleanupCrashPoint
    {
        get;
        set;
    }

    internal InitializationIntentCrashPointV4 InitializationIntentCrashPointV4
    {
        get;
        set;
    }

    internal Func<string, IEnumerable<string>> ConservativeEntryReader { get; set; } =
        Directory.EnumerateFileSystemEntries;

    internal static ReceiptStore CreateProduction()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new ReceiptException(Reason.UnsupportedPlatform);
        }

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        string expected = Path.GetFullPath(Path.Combine(localAppData, "WvacTest", "manual"));
        return new ReceiptStore(expected, production: true);
    }

    internal StoreOutcome Initialize(ManifestInput input) => InitializeCore(
        input,
        privacyDigestKey: null,
        consumedGrantBindingV4: null);

    internal StoreOutcome InitializeWithDigestKey(
        ManifestInput input,
        ReadOnlySpan<byte> privacyDigestKey)
    {
        byte[] callerOwnedCopy = privacyDigestKey.ToArray();
        try
        {
            if (callerOwnedCopy.Length != DigestKeyPlaintextBytes)
            {
                throw new ReceiptException(Reason.InvalidRequest);
            }

            return InitializeCore(input, callerOwnedCopy, consumedGrantBindingV4: null);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(callerOwnedCopy);
        }
    }

    internal StoreOutcome InitializeWithDigestKeyForConsumedGrantV4(
        ManifestInput input,
        ReadOnlySpan<byte> privacyDigestKey,
        ConsumedGrantInitializationBindingV4 consumedGrantBindingV4)
    {
        ArgumentNullException.ThrowIfNull(consumedGrantBindingV4);
        byte[] callerOwnedCopy = privacyDigestKey.ToArray();
        try
        {
            if (callerOwnedCopy.Length != DigestKeyPlaintextBytes)
            {
                throw new ReceiptException(Reason.InvalidRequest);
            }

            return InitializeCore(input, callerOwnedCopy, consumedGrantBindingV4);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(callerOwnedCopy);
        }
    }

    private StoreOutcome InitializeCore(
        ManifestInput input,
        byte[]? privacyDigestKey,
        ConsumedGrantInitializationBindingV4? consumedGrantBindingV4)
    {
        StoredManifest manifest = BuildManifest(input);
        byte[] manifestBytes = StrictJson.Canonicalize(StrictJson.ToElement(manifest));
        try
        {
            if (consumedGrantBindingV4 is not null)
            {
                PrepareInitializationRootV4(
                    consumedGrantBindingV4,
                    manifestBytes);
            }
            else
            {
                EnsureRootForInitialize();
            }

            using FileStream rootLock = AcquireRootLock(create: true);
            if (consumedGrantBindingV4 is not null)
            {
                ValidateInitializationContainerV4(
                    _root,
                    allowCleanupProgress: false);
            }
            else
            {
                ValidateRootEntries(expectRunId: null);
            }

            string runPath = RunPath(input.RunId);
            if (Directory.Exists(runPath) || File.Exists(runPath))
            {
                throw new ReceiptException(Reason.RunAlreadyExists);
            }

            ValidateManifestSizeBeforeRunCreation(input);

            Directory.CreateDirectory(runPath);
            PathGuard.RequireNoReparseComponents(runPath);
            ProtectedAcl.ProtectDirectory(runPath);
            Directory.CreateDirectory(Path.Combine(runPath, AssetsName));
            PathGuard.RequireNoReparse(Path.Combine(runPath, AssetsName));
            ProtectedAcl.ProtectDirectory(Path.Combine(runPath, AssetsName));
            Directory.CreateDirectory(Path.Combine(runPath, RecordsName));
            PathGuard.RequireNoReparse(Path.Combine(runPath, RecordsName));
            ProtectedAcl.ProtectDirectory(Path.Combine(runPath, RecordsName));

            CreateEmptyFile(Path.Combine(runPath, RunLockName));
            using FileStream runLock = AcquireRunLock(runPath);

            // The immutable manifest fixes the exact validated preflight and RunId,
            // but is not an authenticated active run.  No journal key, marker or
            // record becomes visible until the privacy digest key has reached a
            // fully flushed DPAPI staging file (and normally its final name).
            string manifestPath = Path.Combine(runPath, ManifestName);
            if (consumedGrantBindingV4 is not null)
            {
                WriteInitializationManifestV4(manifestPath, manifestBytes);
            }
            else
            {
                WriteImmutable(manifestPath, manifestBytes);
            }
            if (privacyDigestKey is not null)
            {
                CreateDigestKeyAssetLocked(runPath, privacyDigestKey);
            }

            CompleteJournalInitializationLocked(runPath, manifest, manifestBytes);
            if (consumedGrantBindingV4 is not null)
            {
                DeleteFixedProtectedFile(Path.Combine(_root, InitializationIntentV4Name));
            }

            JournalState state = LoadLocked(runPath);
            return new StoreOutcome(state, Mutated: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(manifestBytes);
        }
    }

    internal string DiscoverIncompleteInitializationRunId()
    {
        ValidateExistingRoot();
        using FileStream rootLock = AcquireRootLock(create: false);
        string runId = DiscoverActiveRunIdLocked();
        string runPath = RunPath(runId);
        ValidateIncompleteInitializationLayout(
            runPath,
            expectedManifestBytes: null,
            requireRecoverableDigestKey: false,
            rejectAuthenticatedRecord: true,
            allowCleanupProgress: false);
        return runId;
    }

    internal StoreOutcome RecoverIncompleteInitialization(ManifestInput input)
    {
        ValidateExistingRoot();
        using FileStream rootLock = AcquireRootLock(create: false);
        ValidateRootEntries(input.RunId);
        string runPath = RunPath(input.RunId);
        ValidateRunLockPreOpen(runPath);
        using FileStream runLock = AcquireRunLock(runPath);

        StoredManifest manifest = BuildManifest(input);
        byte[] manifestBytes = StrictJson.Canonicalize(StrictJson.ToElement(manifest));
        try
        {
            ValidateIncompleteInitializationLayout(
                runPath,
                manifestBytes,
                requireRecoverableDigestKey: true,
                rejectAuthenticatedRecord: false,
                allowCleanupProgress: false);
            byte[] recoveredDigestKey = RecoverDigestKeyAssetLocked(runPath);
            CryptographicOperations.ZeroMemory(recoveredDigestKey);
            CompleteJournalInitializationLocked(runPath, manifest, manifestBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(manifestBytes);
        }

        JournalState state = LoadLocked(runPath);
        return new StoreOutcome(state, Mutated: true);
    }

    internal ConsumedGrantInitializationBindingV4
        DiscoverIncompleteInitializationBindingV4()
    {
        ValidateProductionRoot();
        string[] tombstones = FindInitializationSiblingEntriesV4(
            IncompleteInitializationTombstoneSuffixV4 + "-");
        bool rootPresent = Directory.Exists(_root);
        if (!rootPresent && tombstones.Length == 0 && !File.Exists(_root))
        {
            throw new ReceiptException(Reason.RunNotFound);
        }
        if (File.Exists(_root) || tombstones.Length > 1 ||
            (rootPresent && tombstones.Length != 0) ||
            (!rootPresent && tombstones.Length != 1) ||
            tombstones.Any(File.Exists))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        string containerPath = rootPresent ? _root : tombstones[0];
        ValidateInitializationContainerV4(containerPath, allowCleanupProgress: !rootPresent);
        ConsumedGrantInitializationBindingV4 binding =
            ReadInitializationIntentV4(containerPath).Binding;
        if (!rootPresent && !string.Equals(
                containerPath,
                IncompleteInitializationTombstonePathV4(binding.GrantId),
                StringComparison.OrdinalIgnoreCase))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        RequireOnlyExpectedInitializationRunV4(
            containerPath,
            binding.RunId,
            allowMissingRun: true);
        return binding;
    }

    internal string? DiscoverInitializationStagingGrantIdV4()
    {
        ValidateProductionRoot();
        string[] staging = FindInitializationSiblingEntriesV4(
            InitializationStagingSuffixV4);
        if (staging.Length == 0)
        {
            return null;
        }
        if (staging.Length != 1 || File.Exists(staging[0]) ||
            Directory.Exists(_root) || File.Exists(_root) ||
            FindInitializationSiblingEntriesV4(
                IncompleteInitializationTombstoneSuffixV4 + "-").Length != 0)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        string leaf = Path.GetFileName(staging[0]);
        string prefix = Path.GetFileName(_root) + InitializationStagingSuffixV4;
        string grantId = leaf[prefix.Length..];
        if (!ContractPatterns.IsUuidV4(grantId) || !string.Equals(
                staging[0],
                InitializationStagingPathV4(grantId),
                StringComparison.OrdinalIgnoreCase))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        PathGuard.RequireNoReparseComponents(staging[0]);
        string? parent = Path.GetDirectoryName(staging[0]);
        if (parent is null)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        PathGuard.RequireNoReparseComponents(parent);
        ProtectedAcl.VerifyDirectory(parent);
        return grantId;
    }

    internal string? DiscoverIncompleteInitializationCleanupGrantIdV4()
    {
        ValidateProductionRoot();
        string[] tombstones = FindInitializationSiblingEntriesV4(
            IncompleteInitializationTombstoneSuffixV4 + "-");
        if (tombstones.Length == 0)
        {
            return null;
        }
        if (tombstones.Length != 1 || File.Exists(tombstones[0]) ||
            Directory.Exists(_root) || File.Exists(_root) ||
            FindInitializationSiblingEntriesV4(InitializationStagingSuffixV4).Length != 0)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        string leaf = Path.GetFileName(tombstones[0]);
        string prefix = Path.GetFileName(_root) +
            IncompleteInitializationTombstoneSuffixV4 + "-";
        string grantId = leaf[prefix.Length..];
        if (!ContractPatterns.IsUuidV4(grantId) || !string.Equals(
                tombstones[0],
                IncompleteInitializationTombstonePathV4(grantId),
                StringComparison.OrdinalIgnoreCase))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        PathGuard.RequireNoReparseComponents(tombstones[0]);
        ProtectedAcl.VerifyDirectory(tombstones[0]);
        return grantId;
    }

    internal void CleanupInitializationStagingV4(
        ManifestInput input,
        ConsumedGrantInitializationBindingV4 binding)
    {
        ArgumentNullException.ThrowIfNull(binding);
        ValidateProductionRoot();
        StoredManifest manifest = BuildManifest(input);
        byte[] manifestBytes = StrictJson.Canonicalize(StrictJson.ToElement(manifest));
        string stagingPath = InitializationStagingPathV4(binding.GrantId);
        try
        {
            if (Directory.Exists(_root) || File.Exists(_root) ||
                !Directory.Exists(stagingPath) || File.Exists(stagingPath))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            PathGuard.RequireNoReparseComponents(stagingPath);
            // The exact grant-ID leaf is discovered under a protected parent,
            // then the self-hashed consumed claim is authenticated by the
            // caller. Only after that authority check may a crash-created,
            // inherited-ACL staging directory be normalized for deletion.
            ProtectedAcl.ProtectDirectory(stagingPath);
            ValidateInitializationStagingV4(stagingPath, binding.GrantId);
            string intent = Path.Combine(stagingPath, InitializationIntentV4Name);
            string temp = Path.Combine(stagingPath, InitializationIntentTempV4Name);
            if (File.Exists(intent))
            {
                RequireInitializationIntentV4(stagingPath, binding, manifestBytes);
            }
            if (File.Exists(temp))
            {
                FileInfo info = new(temp);
                if (info.Length > InitializationIntentV4MaximumBytes)
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }
                ProtectedAcl.ProtectFile(temp);
                DeleteFixedProtectedFile(temp);
            }
            if (File.Exists(intent))
            {
                DeleteFixedProtectedFile(intent);
            }
            string rootLock = Path.Combine(stagingPath, RootLockName);
            if (File.Exists(rootLock))
            {
                ProtectedAcl.ProtectFile(rootLock);
                DeleteFixedProtectedFile(rootLock);
            }
            if (Directory.GetFileSystemEntries(stagingPath).Length != 0)
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            Directory.Delete(stagingPath, recursive: false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(manifestBytes);
        }
    }

    internal StoreOutcome RecoverIncompleteInitializationV4(
        ManifestInput input,
        ConsumedGrantInitializationBindingV4 binding)
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (!Directory.Exists(_root))
        {
            if (File.Exists(_root))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            throw new ReceiptException(Reason.RunNotFound);
        }
        ValidateExistingRoot();
        using FileStream rootLock = AcquireRootLock(create: false);
        ValidateRootEntriesV4(input.RunId);
        string runPath = RunPath(input.RunId);
        ValidateRunLockPreOpen(runPath);
        using FileStream runLock = AcquireRunLock(runPath);

        StoredManifest manifest = BuildManifest(input);
        byte[] manifestBytes = StrictJson.Canonicalize(StrictJson.ToElement(manifest));
        try
        {
            RequireInitializationIntentV4(_root, binding, manifestBytes);
            string recordZero = Path.Combine(
                runPath,
                RecordsName,
                RecordFileName(0));
            JournalState state;
            if (File.Exists(recordZero))
            {
                state = LoadLocked(runPath);
            }
            else
            {
                ValidateIncompleteInitializationLayout(
                    runPath,
                    manifestBytes,
                    requireRecoverableDigestKey: true,
                    rejectAuthenticatedRecord: true,
                    allowCleanupProgress: false);
                byte[] recoveredDigestKey = RecoverDigestKeyAssetLocked(runPath);
                CryptographicOperations.ZeroMemory(recoveredDigestKey);
                CompleteJournalInitializationLocked(runPath, manifest, manifestBytes);
                state = LoadLocked(runPath);
            }

            DeleteFixedProtectedFile(Path.Combine(_root, InitializationIntentV4Name));
            return new StoreOutcome(state, Mutated: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(manifestBytes);
        }
    }

    internal void CleanupIncompleteInitializationV4(
        ManifestInput input,
        ConsumedGrantInitializationBindingV4 binding)
    {
        ArgumentNullException.ThrowIfNull(binding);
        ValidateProductionRoot();
        StoredManifest manifest = BuildManifest(input);
        byte[] manifestBytes = StrictJson.Canonicalize(StrictJson.ToElement(manifest));
        string tombstonePath = IncompleteInitializationTombstonePathV4(
            binding.GrantId);
        try
        {
            if ((Directory.Exists(_root) || File.Exists(_root)) &&
                (Directory.Exists(tombstonePath) || File.Exists(tombstonePath)))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }

            if (Directory.Exists(_root))
            {
                ValidateExistingRoot();
                using (FileStream rootLock = AcquireRootLock(create: false))
                {
                    ValidateInitializationContainerV4(
                        _root,
                        allowCleanupProgress: false);
                    RequireInitializationIntentV4(_root, binding, manifestBytes);
                    RequireOnlyExpectedInitializationRunV4(
                        _root,
                        binding.RunId,
                        allowMissingRun: true);
                    string runPath = RunPath(input.RunId);
                    if (Directory.Exists(runPath))
                    {
                        ValidateIncompleteInitializationLayoutV4ForCleanup(runPath);
                    }
                    else if (File.Exists(runPath))
                    {
                        throw new ReceiptException(Reason.UnsafeStorage);
                    }
                }

                AtomicFile.MoveNoReplaceWriteThrough(_root, tombstonePath);
                PathGuard.RequireNoReparseComponents(tombstonePath);
                ProtectedAcl.VerifyDirectory(tombstonePath);
                if (IncompleteInitializationCleanupCrashPoint ==
                    IncompleteInitializationCleanupCrashPoint.AfterRootTombstoneRename)
                {
                    IncompleteInitializationCleanupCrashPoint =
                        IncompleteInitializationCleanupCrashPoint.None;
                    throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
                }
            }
            else if (File.Exists(_root))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }

            if (!Directory.Exists(tombstonePath) || File.Exists(tombstonePath))
            {
                throw new ReceiptException(Reason.RunNotFound);
            }

            string tombstoneIntent = Path.Combine(
                tombstonePath,
                InitializationIntentV4Name);
            if (File.Exists(tombstoneIntent))
            {
                RequireInitializationIntentV4(tombstonePath, binding, manifestBytes);
            }
            DeleteIncompleteInitializationTombstoneV4(tombstonePath, binding.RunId);
            if (Directory.Exists(_root) || File.Exists(_root) ||
                Directory.Exists(tombstonePath) || File.Exists(tombstonePath))
            {
                throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(manifestBytes);
        }
    }

    internal StoreOutcome Verify(string runId)
    {
        if (!Directory.Exists(_root))
        {
            throw new ReceiptException(Reason.RunNotFound);
        }

        ValidateExistingRoot();
        using FileStream rootLock = AcquireRootLock(create: false);
        ValidateRootEntries(runId);
        string runPath = RunPath(runId);
        if (!Directory.Exists(runPath))
        {
            throw new ReceiptException(Reason.RunNotFound);
        }

        ValidateRunLockPreOpen(runPath);
        using FileStream runLock = AcquireRunLock(runPath);
        return new StoreOutcome(LoadLocked(runPath), Mutated: false);
    }

    internal StoreOutcome VerifyActive() =>
        WithVerifiedActiveRun(static (_, _, state) => new StoreOutcome(state, Mutated: false));

    internal StoreOutcome Append(AppendRequest request)
    {
        return MutateExisting(request.RunId, (runPath, key, state, records) =>
            AppendLocked(runPath, key, state, records, request));
    }

    internal bool CanAppendSecurityReadbackAsPass(JsonElement payload) =>
        WithVerifiedActiveRun((_, _, state) =>
        {
            RecoverySnapshot before = state.ToRecoverySnapshot();
            state.Apply("security-readback", payload.Clone());
            RecoverySnapshot after = state.ToRecoverySnapshot();
            bool consumedOneGate =
                before.RequiredSecurityReadbacks.Count ==
                    after.RequiredSecurityReadbacks.Count + 1 ||
                before.PendingRollbackAttempts.Count ==
                    after.PendingRollbackAttempts.Count + 1;
            return consumedOneGate &&
                before.ActiveMutationIds.Count == after.ActiveMutationIds.Count + 1;
        });

    internal bool CanAppendPreSecurityReadbackAsPass(JsonElement payload) =>
        WithVerifiedActiveRun((_, _, state) =>
        {
            RecoverySnapshot before = state.ToRecoverySnapshot();
            state.Apply("security-readback", payload.Clone());
            RecoverySnapshot after = state.ToRecoverySnapshot();
            return before.Phase == nameof(ForwardPhase.PreSecurityReadback) &&
                after.Phase == nameof(ForwardPhase.BitLockerStarted) &&
                before.ActiveMutationIds.SequenceEqual(
                    after.ActiveMutationIds,
                    StringComparer.Ordinal) &&
                before.RequiredSecurityReadbacks.SequenceEqual(
                    after.RequiredSecurityReadbacks,
                    StringComparer.Ordinal) &&
                before.PendingRollbackAttempts.SequenceEqual(
                    after.PendingRollbackAttempts,
                    StringComparer.Ordinal);
        });

    internal bool CanAppendBitLockerSuspendedReadbackAsPass(JsonElement payload) =>
        WithVerifiedActiveRun((_, _, state) =>
        {
            RecoverySnapshot before = state.ToRecoverySnapshot();
            state.Apply("security-readback", payload.Clone());
            RecoverySnapshot after = state.ToRecoverySnapshot();
            return before.Phase == nameof(ForwardPhase.BitLockerSuspendedReadback) &&
                after.Phase == nameof(ForwardPhase.SecureBootStarted) &&
                before.ActiveMutationIds.SequenceEqual(
                    after.ActiveMutationIds,
                    StringComparer.Ordinal) &&
                before.RequiredSecurityReadbacks.SequenceEqual(
                    after.RequiredSecurityReadbacks,
                    StringComparer.Ordinal) &&
                before.PendingRollbackAttempts.SequenceEqual(
                    after.PendingRollbackAttempts,
                    StringComparer.Ordinal);
        });

    internal bool CanAppendSecureBootOffReadbackAsPass(JsonElement payload) =>
        WithVerifiedActiveRun((_, _, state) =>
        {
            RecoverySnapshot before = state.ToRecoverySnapshot();
            state.Apply("security-readback", payload.Clone());
            RecoverySnapshot after = state.ToRecoverySnapshot();
            return before.Phase == nameof(ForwardPhase.SecureBootOffReadback) &&
                after.Phase == nameof(ForwardPhase.TestSigningStarted) &&
                before.ActiveMutationIds.SequenceEqual(
                    after.ActiveMutationIds,
                    StringComparer.Ordinal) &&
                before.RequiredSecurityReadbacks.SequenceEqual(
                    after.RequiredSecurityReadbacks,
                    StringComparer.Ordinal) &&
                before.PendingRollbackAttempts.SequenceEqual(
                    after.PendingRollbackAttempts,
                    StringComparer.Ordinal);
        });

    internal bool CanAppendTestSigningOnReadbackAsPass(JsonElement payload) =>
        WithVerifiedActiveRun((_, _, state) =>
        {
            RecoverySnapshot before = state.ToRecoverySnapshot();
            state.Apply("security-readback", payload.Clone());
            RecoverySnapshot after = state.ToRecoverySnapshot();
            return before.Phase == nameof(ForwardPhase.TestSigningOnReadback) &&
                after.Phase == nameof(ForwardPhase.InstallWindowStart) &&
                before.ActiveMutationIds.SequenceEqual(
                    after.ActiveMutationIds,
                    StringComparer.Ordinal) &&
                before.RequiredSecurityReadbacks.SequenceEqual(
                    after.RequiredSecurityReadbacks,
                    StringComparer.Ordinal) &&
                before.PendingRollbackAttempts.SequenceEqual(
                    after.PendingRollbackAttempts,
                    StringComparer.Ordinal);
        });

    internal SecureBootDisableReconciliationStatus
        ClassifySecureBootDisableReconciliation(
        JsonElement completionPayload,
        JsonElement readbackPayload) =>
        WithVerifiedActiveRun((_, _, state) =>
        {
            RecoverySnapshot before = state.ToRecoverySnapshot();
            try
            {
                state.Apply("mutation-complete", completionPayload.Clone());
            }
            catch (ReceiptException)
            {
                return SecureBootDisableReconciliationStatus.Invalid;
            }
            RecoverySnapshot completed = state.ToRecoverySnapshot();
            SecureBootDisableReconciliationStatus status =
                state.ClassifySecureBootDisableReadback(readbackPayload);
            if (status != SecureBootDisableReconciliationStatus.Ready)
            {
                return status;
            }
            state.Apply("security-readback", readbackPayload.Clone());
            RecoverySnapshot readBack = state.ToRecoverySnapshot();
            return before.Phase == nameof(ForwardPhase.SecureBootCompleted) &&
                completed.Phase == nameof(ForwardPhase.SecureBootOffReadback) &&
                readBack.Phase == nameof(ForwardPhase.TestSigningStarted) &&
                before.ActiveMutationIds.SequenceEqual(
                    completed.ActiveMutationIds,
                    StringComparer.Ordinal) &&
                completed.ActiveMutationIds.SequenceEqual(
                    readBack.ActiveMutationIds,
                    StringComparer.Ordinal) &&
                before.RequiredSecurityReadbacks.SequenceEqual(
                    readBack.RequiredSecurityReadbacks,
                    StringComparer.Ordinal) &&
                before.PendingRollbackAttempts.SequenceEqual(
                    readBack.PendingRollbackAttempts,
                    StringComparer.Ordinal)
                ? SecureBootDisableReconciliationStatus.Ready
                : SecureBootDisableReconciliationStatus.Invalid;
        });

    internal TestSigningEnablementReconciliationStatus
        ClassifyTestSigningEnablementReconciliation(
        JsonElement completionPayload,
        JsonElement readbackPayload) =>
        WithVerifiedActiveRun((_, _, state) =>
        {
            RecoverySnapshot before = state.ToRecoverySnapshot();
            try
            {
                state.Apply("mutation-complete", completionPayload.Clone());
            }
            catch (ReceiptException)
            {
                return TestSigningEnablementReconciliationStatus.Invalid;
            }
            RecoverySnapshot completed = state.ToRecoverySnapshot();
            TestSigningEnablementReconciliationStatus status =
                state.ClassifyTestSigningEnablementReadback(readbackPayload);
            if (status != TestSigningEnablementReconciliationStatus.Ready)
            {
                return before.Phase == nameof(ForwardPhase.TestSigningCompleted) &&
                    completed.Phase == nameof(ForwardPhase.TestSigningOnReadback) &&
                    before.ActiveMutationIds.SequenceEqual(
                        completed.ActiveMutationIds,
                        StringComparer.Ordinal) &&
                    before.RequiredSecurityReadbacks.SequenceEqual(
                        completed.RequiredSecurityReadbacks,
                        StringComparer.Ordinal) &&
                    before.PendingRollbackAttempts.SequenceEqual(
                        completed.PendingRollbackAttempts,
                        StringComparer.Ordinal)
                        ? status
                        : TestSigningEnablementReconciliationStatus.Invalid;
            }
            state.Apply("security-readback", readbackPayload.Clone());
            RecoverySnapshot readBack = state.ToRecoverySnapshot();
            return before.Phase == nameof(ForwardPhase.TestSigningCompleted) &&
                completed.Phase == nameof(ForwardPhase.TestSigningOnReadback) &&
                readBack.Phase == nameof(ForwardPhase.InstallWindowStart) &&
                before.ActiveMutationIds.SequenceEqual(
                    readBack.ActiveMutationIds,
                    StringComparer.Ordinal) &&
                before.RequiredSecurityReadbacks.SequenceEqual(
                    readBack.RequiredSecurityReadbacks,
                    StringComparer.Ordinal) &&
                before.PendingRollbackAttempts.SequenceEqual(
                    readBack.PendingRollbackAttempts,
                    StringComparer.Ordinal)
                    ? TestSigningEnablementReconciliationStatus.Ready
                    : TestSigningEnablementReconciliationStatus.Invalid;
        });

    private void AppendLocked(
        string runPath,
        byte[] key,
        JournalState state,
        IReadOnlyList<VerifiedRecord> records,
        AppendRequest request)
    {
        int sequence = records.Count;
        string previous = records[^1].FullSha256;
        if (!state.ForwardAllowed)
        {
            state.Apply(request.Kind, request.Payload);
            WriteRecord(runPath, key, state.ManifestSha256, sequence, previous, request.Kind, request.Payload);
            return;
        }

        byte[] payloadCanonical = StrictJson.Canonicalize(request.Payload);
        try
        {
            string payloadSha256 = StrictJson.Sha256Hex(payloadCanonical);
            string evidenceSha256 = ComputeAppendIntentEvidence(request.Kind, payloadCanonical);
            Dictionary<string, object?> intentFields = new()
            {
                ["requestKind"] = request.Kind,
                ["requestPayloadSha256"] = payloadSha256,
                ["evidenceSha256"] = evidenceSha256,
            };
            if (request.Kind == "mutation-complete")
            {
                intentFields["requestPayload"] = request.Payload;
            }

            JsonElement intentPayload = StrictJson.ToElement(intentFields);
            string intentRecordSha256 = WriteRecord(
                runPath,
                key,
                state.ManifestSha256,
                sequence,
                previous,
                AppendIntentKind,
                intentPayload,
                AtomicRecordRole.AppendIntent);

            try
            {
                state.Apply(request.Kind, request.Payload);
            }
            catch (ReceiptException exception)
            {
                throw new ReceiptException(exception.Reason, receiptStoreMutated: true);
            }

            JsonElement commitPayload = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["intentRecordSha256"] = intentRecordSha256,
                ["requestKind"] = request.Kind,
                ["requestPayloadSha256"] = payloadSha256,
                ["requestPayload"] = request.Payload,
            });
            try
            {
                WriteRecord(
                    runPath,
                    key,
                    state.ManifestSha256,
                    sequence + 1,
                    intentRecordSha256,
                    AppendCommitKind,
                    commitPayload,
                    AtomicRecordRole.AppendCommit);
            }
            catch (ReceiptException exception) when (!exception.ReceiptStoreMutated)
            {
                throw new ReceiptException(exception.Reason, receiptStoreMutated: true);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payloadCanonical);
        }
    }

    internal StoreOutcome Seal(string runId)
    {
        return MutateExisting(runId, (runPath, key, state, records) =>
        {
            JsonElement payload = state.CreateSealPayload();
            int sequence = records.Count;
            string previous = records[^1].FullSha256;
            WriteRecord(runPath, key, state.ManifestSha256, sequence, previous, "seal", payload);
        });
    }

    internal StoreOutcome RecordReceiptIndex(string runId)
    {
        return MutateExisting(runId, (runPath, key, state, records) =>
        {
            JsonElement payload = state.CreateReceiptIndexPayload();
            AppendLocked(
                runPath,
                key,
                state,
                records,
                new AppendRequest(runId, "receipt-index", payload));
        });
    }

    internal StoreOutcome RecordTrialObserverReady(
        string runId,
        TrialObserverReadyEvidenceV2 evidence) =>
        MutateExisting(runId, (runPath, key, state, records) =>
        {
            JsonElement payload = state.CreateTrialObserverReadyPayload(evidence);
            AppendLocked(
                runPath,
                key,
                state,
                records,
                new AppendRequest(runId, "observer-ready", payload));
        });

    internal StoreOutcome RecordTrialVerifyComplete(
        string runId,
        TrialVerifyEvidenceV2 evidence) =>
        MutateExisting(runId, (runPath, key, state, records) =>
        {
            JsonElement payload = state.CreateTrialVerifyPayload(evidence);
            AppendLocked(
                runPath,
                key,
                state,
                records,
                new AppendRequest(runId, "verify-complete", payload));
        });

    internal StoreOutcome RecordTrialObserverComplete(
        string runId,
        TrialObserverCompleteEvidenceV2 evidence) =>
        MutateExisting(runId, (runPath, key, state, records) =>
        {
            JsonElement payload = state.CreateTrialObserverCompletePayload(evidence);
            AppendLocked(
                runPath,
                key,
                state,
                records,
                new AppendRequest(runId, "observer-complete", payload));
        });

    internal StoreOutcome RecordSignedAssets(string runId)
    {
        return MutateExisting(runId, (runPath, key, state, records) =>
        {
            if (state.Manifest.RunId != runId ||
                state.Phase != ForwardPhase.SignedAssetsReceipt ||
                !state.ForwardAllowed ||
                !state.ActiveMutationIds.Contains(
                    "create-test-certificate",
                    StringComparer.Ordinal) ||
                !state.ActiveMutationIds.Contains(
                    "create-signed-assets",
                    StringComparer.Ordinal))
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }

            MutationSelectorFacts certificate =
                state.ReadMutationSelectorFacts("create-test-certificate");
            MutationSelectorFacts assets =
                state.ReadMutationSelectorFacts("create-signed-assets");
            if (certificate.PartialRealization || assets.PartialRealization ||
                certificate.CertificatePublicDerSha256 is null ||
                certificate.CertificateThumbprintSha256 is null ||
                certificate.CertificateKeyContainerSha256 is null ||
                certificate.CertificateStoreSetSha256 is null ||
                assets.SignedInfSha256 is null ||
                assets.SignedSysSha256 is null ||
                assets.SignedCatSha256 is null ||
                assets.SignedAssetState != "present")
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }

            string packagePath = Path.Combine(runPath, AssetsName, PackageAssetName);
            using PackageFileCustody package = OpenPackageFileCustody(
                packagePath,
                state.Manifest.PackageSha256["inf"]);
            RequireCustodyMatchesSelector(package, assets, Reason.UnsafeStorage);
            ValidatePackageDirectoryEntries(packagePath, allowPartial: false);
            using DigestKeyEnvelopeCustody digestKey = new(runPath);
            if (!package.ConfirmCurrent() || !digestKey.ConfirmCurrent())
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }

            JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["canonicalPackageBindingSha256"] = BindingDigests.Package(state.Manifest),
                ["signedInfSha256"] = package.InfSha256,
                ["signedSysSha256"] = package.SysSha256,
                ["signedCatSha256"] = package.CatSha256,
                ["certificatePublicDerSha256"] =
                    certificate.CertificatePublicDerSha256,
                ["certificateThumbprintSha256"] =
                    certificate.CertificateThumbprintSha256,
                ["certificateKeyContainerSha256"] =
                    certificate.CertificateKeyContainerSha256,
                ["certificateStoreSetSha256"] =
                    certificate.CertificateStoreSetSha256,
                ["dpapiEnvelopeSha256"] = digestKey.Sha256,
                ["pass"] = true,
            });
            AppendLocked(
                runPath,
                key,
                state,
                records,
                new AppendRequest(runId, "signed-assets", payload));
            if (!package.ConfirmCurrent() || !digestKey.ConfirmCurrent())
            {
                throw new ReceiptException(
                    Reason.StorageFailure,
                    receiptStoreMutated: true);
            }
        });
    }

    internal void AppendProtocolRecordForSelfTest(string kind, JsonElement payload)
    {
        if (_production || (kind != AppendIntentKind && kind != AppendCommitKind))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        MutateExisting(StoredManifestRunIdForSelfTest(), (runPath, key, state, records) =>
        {
            WriteRecord(
                runPath,
                key,
                state.ManifestSha256,
                records.Count,
                records[^1].FullSha256,
                kind,
                payload);
        });
    }

    internal static string ComputeAppendIntentEvidenceForSelfTest(
        string requestKind,
        ReadOnlySpan<byte> payloadCanonical) =>
        ComputeAppendIntentEvidence(requestKind, payloadCanonical);

    internal bool ConservativeRunExists()
    {
        try
        {
            FileAttributes attributes;
            try
            {
                attributes = File.GetAttributes(_root);
            }
            catch (Exception exception) when (exception is DirectoryNotFoundException or FileNotFoundException)
            {
                return false;
            }

            if ((attributes & FileAttributes.Directory) == 0 ||
                (attributes & FileAttributes.ReparsePoint) != 0)
            {
                return true;
            }

            return ConservativeEntryReader(_root).Any();
        }
        catch
        {
            return true;
        }
    }

    internal string DiscoverVerifiedActiveRunId()
    {
        return WithVerifiedActiveRun(static (runId, _, _) => runId);
    }

    internal RecoverySnapshot ReadRecoverySnapshot()
    {
        return WithVerifiedActiveRun(BuildRecoverySnapshotLocked);
    }

    private RecoverySnapshot BuildRecoverySnapshotLocked(
        string runId,
        string runPath,
        JournalState state)
    {
        string digestKeyPath = Path.Combine(runPath, AssetsName, DigestKeyAssetName);
        string digestKeyStagingPath = Path.Combine(
            runPath, AssetsName, DigestKeyStagingName);
        string endpointSelectorPath = Path.Combine(runPath, AssetsName, SelectorAssetName);
        string packagePath = Path.Combine(runPath, AssetsName, PackageAssetName);
        string packageStagingPath = Path.Combine(runPath, AssetsName, PackageStagingName);
        string packageDeletePath = Path.Combine(
            runPath, AssetsName, PackageDeleteTombstoneName);
        bool digestKeyPresent = File.Exists(digestKeyPath);
        bool endpointSelectorPresent = File.Exists(endpointSelectorPath);
        string? endpointSelectorAssetSha256 = null;
        if (endpointSelectorPresent)
        {
            byte[] selectorBytes = ReadAsset(
                runPath,
                SelectorAssetName,
                EndpointSelectorMaximumBytes);
            try
            {
                EndpointSelectorAsset selector = ParseEndpointSelector(selectorBytes, runId);
                MatchEndpointSelectorToJournalWhenPresent(state, selector);
                endpointSelectorAssetSha256 = StrictJson.Sha256Hex(selectorBytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(selectorBytes);
            }
        }

        string signedPackageState = ValidateAndReadSignedPackageState(
            packagePath,
            packageStagingPath,
            packageDeletePath,
            state);

        return state.ToRecoverySnapshot() with
        {
            DigestKeyAssetPresent = digestKeyPresent,
            DigestKeyAssetState = digestKeyPresent
                ? "present"
                : File.Exists(digestKeyStagingPath)
                    ? "staging"
                    : "absent",
            EndpointSelectorAssetPresent = endpointSelectorPresent,
            EndpointSelectorAssetSha256 = endpointSelectorAssetSha256,
            SignedPackageAssetState = signedPackageState,
        };
    }

    internal StoredManifest ReadRecoveryManifest()
    {
        return WithVerifiedActiveRun(static (_, _, state) => state.Manifest with
        {
            PackageSha256 = new Dictionary<string, string>(state.Manifest.PackageSha256, StringComparer.Ordinal),
            ToolPins = new Dictionary<string, string>(state.Manifest.ToolPins, StringComparer.Ordinal),
            PreflightEvidence = state.Manifest.PreflightEvidence.Clone(),
            SecurityBaseline = state.Manifest.SecurityBaseline.Clone(),
            AudioBaseline = state.Manifest.AudioBaseline.Clone(),
            InitialResidue = state.Manifest.InitialResidue.Clone(),
            RollbackPlan = Array.AsReadOnly(state.Manifest.RollbackPlan.ToArray()),
        });
    }

    internal PrivacySafeFinalEvidence ReadPrivacySafeFinalEvidence()
    {
        ValidateProductionRoot();
        if (Directory.Exists(_root))
        {
            return WithVerifiedActiveRunAndRecords(static (_, _, state, records) =>
                BuildPrivacySafeFinalEvidence(state, records));
        }
        string tombstonePath = RootCleanupTombstonePath();
        if (File.Exists(_root) || Directory.Exists(tombstonePath) ||
            File.Exists(tombstonePath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        // PASS authority exists only while the authenticated journal is active.
        // A standalone post-cleanup file is caller-writable evidence, not a trust
        // anchor, and therefore can never resurrect a completed PASS.
        throw new ReceiptException(Reason.RunNotFound);
    }

    internal PrivacySafeFinalEvidence CleanupSealedRun()
    {
        ValidateProductionRoot();
        string tombstonePath = RootCleanupTombstonePath();
        if ((Directory.Exists(_root) || File.Exists(_root)) &&
            (Directory.Exists(tombstonePath) || File.Exists(tombstonePath)))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        PrivacySafeFinalEvidence? authenticatedEvidence = null;
        if (Directory.Exists(_root))
        {
            string intentPath = Path.Combine(_root, CleanupIntentName);
            CleanupIntent intent;
            if (!File.Exists(intentPath))
            {
                intent = CreateCleanupIntent();
                if (CleanupCrashPoint == SealedCleanupCrashPoint.AfterIntent)
                {
                    CleanupCrashPoint = SealedCleanupCrashPoint.None;
                    throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
                }
            }
            else
            {
                intent = ReadCleanupIntent(_root, verifyCompleteJournal: true);
            }

            authenticatedEvidence = intent.FinalEvidence;

            intent = ReadCleanupIntent(_root, verifyCompleteJournal: true);
            RequireSameFinalEvidence(authenticatedEvidence, intent.FinalEvidence);
            if (File.Exists(tombstonePath) || Directory.Exists(tombstonePath))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            AtomicFile.MoveNoReplaceWriteThrough(_root, tombstonePath);
            PathGuard.RequireNoReparseComponents(tombstonePath);
            ProtectedAcl.VerifyDirectory(tombstonePath);
            if (CleanupCrashPoint == SealedCleanupCrashPoint.AfterRootTombstoneRename)
            {
                CleanupCrashPoint = SealedCleanupCrashPoint.None;
                throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
            }
        }
        else if (File.Exists(_root))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        if (Directory.Exists(tombstonePath))
        {
            CleanupIntent intent;
            if (authenticatedEvidence is null)
            {
                // First validate the fixed cleanup layout without treating the
                // unauthenticated intent as PASS authority. The presence of the
                // exact run directory then selects whether a complete journal
                // is still available for authentication.
                intent = ReadCleanupIntent(tombstonePath, verifyCompleteJournal: false);
                if (Directory.Exists(Path.Combine(tombstonePath, intent.RunId)))
                {
                    // A crash immediately after rename still has a complete,
                    // authenticated journal and may safely resume with PASS.
                    intent = ReadCleanupIntent(tombstonePath, verifyCompleteJournal: true);
                    authenticatedEvidence = intent.FinalEvidence;
                }
                // Once journal deletion has begun, the remaining intent is
                // cleanup guidance only; its self-hash cannot authorize PASS.
            }
            else
            {
                intent = ReadCleanupIntent(tombstonePath, verifyCompleteJournal: false);
                RequireSameFinalEvidence(authenticatedEvidence, intent.FinalEvidence);
            }
            DeleteCleanupTombstone(tombstonePath, intent);
        }
        else if (File.Exists(tombstonePath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        if (Directory.Exists(_root) || File.Exists(_root) ||
            Directory.Exists(tombstonePath) || File.Exists(tombstonePath) ||
            authenticatedEvidence is null)
        {
            throw new ReceiptException(Reason.RunNotFound, receiptStoreMutated: true);
        }
        return authenticatedEvidence;
    }

    internal void CleanupIncompleteInitialization()
    {
        ValidateProductionRoot();
        string tombstonePath = IncompleteInitializationTombstonePath();
        if ((Directory.Exists(_root) || File.Exists(_root)) &&
            (Directory.Exists(tombstonePath) || File.Exists(tombstonePath)))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        if (Directory.Exists(_root))
        {
            ValidateExistingRoot();
            using (FileStream rootLock = AcquireRootLock(create: false))
            {
                string runId = DiscoverActiveRunIdLocked();
                string runPath = RunPath(runId);
                ValidateRunLockPreOpen(runPath);
                using FileStream runLock = AcquireRunLock(runPath);
                ValidateIncompleteInitializationLayout(
                    runPath,
                    expectedManifestBytes: null,
                    requireRecoverableDigestKey: false,
                    rejectAuthenticatedRecord: true,
                    allowCleanupProgress: false);
            }

            if (File.Exists(tombstonePath) || Directory.Exists(tombstonePath))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }

            AtomicFile.MoveNoReplaceWriteThrough(_root, tombstonePath);
            PathGuard.RequireNoReparseComponents(tombstonePath);
            ProtectedAcl.VerifyDirectory(tombstonePath);
            if (IncompleteInitializationCleanupCrashPoint ==
                IncompleteInitializationCleanupCrashPoint.AfterRootTombstoneRename)
            {
                IncompleteInitializationCleanupCrashPoint =
                    IncompleteInitializationCleanupCrashPoint.None;
                throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
            }
        }
        else if (File.Exists(_root))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        if (!Directory.Exists(tombstonePath))
        {
            if (File.Exists(tombstonePath))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }

            throw new ReceiptException(Reason.RunNotFound);
        }

        DeleteIncompleteInitializationTombstone(tombstonePath);
        if (Directory.Exists(_root) || File.Exists(_root) ||
            Directory.Exists(tombstonePath) || File.Exists(tombstonePath))
        {
            throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
        }
    }

    internal ExactRollbackSelector ReadExactRollbackSelector(string forwardId)
    {
        if (string.IsNullOrEmpty(forwardId) || forwardId.Length > 32)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        return WithVerifiedActiveRun((_, _, state) =>
            new ExactRollbackSelector(state.ReadExactActiveRollbackSelector(forwardId)));
    }

    internal ExactTestSigningRollbackBinding ReadExactTestSigningRollbackBinding()
    {
        return WithVerifiedActiveRun((_, _, state) =>
        {
            JsonElement security = state.Manifest.SecurityBaseline;
            bool elementPresent = security
                .GetProperty("bcdTestSigningElementPresent").GetBoolean();
            JsonElement elementValue = security.GetProperty("bcdTestSigningValue");
            bool? expectedElementValue = elementValue.ValueKind == JsonValueKind.Null
                ? null
                : elementValue.GetBoolean();
            return new ExactTestSigningRollbackBinding(
                new ExactRollbackSelector(
                    state.ReadExactActiveRollbackSelector("enable-testsigning")),
                state.Manifest.RunId,
                state.ManifestSha256,
                state.Manifest.TargetScopeSha256,
                BindingDigests.SourceAndPackage(state.Manifest),
                state.Manifest.BaselineSha256,
                elementPresent,
                expectedElementValue);
        });
    }

    internal ExactBitLockerRollbackBinding ReadExactBitLockerRollbackBinding()
    {
        return WithVerifiedActiveRun((_, _, state) =>
        {
            if (!state.TryReadExactMutationSelector(
                    "suspend-bitlocker",
                    out JsonElement selectorElement))
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }
            return CreateExactBitLockerRollbackBinding(state, selectorElement);
        });
    }

    internal ExactBitLockerForwardBinding ReadExactBitLockerForwardBinding() =>
        WithVerifiedActiveRun((_, _, state) =>
            state.ReadExactBitLockerForwardBinding());

    internal ExactTestSigningForwardBinding ReadExactTestSigningForwardBinding() =>
        WithVerifiedActiveRun((_, _, state) =>
            state.ReadExactTestSigningForwardBinding());

    internal string? ReadHistoricalBitLockerVolumeIdentitySha256() =>
        WithVerifiedActiveRun((_, _, state) =>
        {
            return state.TryReadExactMutationSelector(
                    "suspend-bitlocker",
                    out JsonElement selectorElement)
                ? CreateExactBitLockerRollbackBinding(state, selectorElement)
                    .VolumeIdentitySha256
                : null;
        });

    private static ExactBitLockerRollbackBinding
        CreateExactBitLockerRollbackBinding(
            JournalState state,
            JsonElement selectorElement)
    {
        Dictionary<string, JsonElement> envelope = StrictJson.RequireObject(
            selectorElement,
            "schema",
            "runId",
            "manifestSha256",
            "forwardId",
            "inverseId",
            "targetScopeSha256",
            "sourceAndPackageBindingSha256",
            "selectorType",
            "selectorData");
        Dictionary<string, JsonElement> data = StrictJson.RequireObject(
            envelope["selectorData"],
            "volumeIdentitySha256",
            "baselineReadbackSha256",
            "baselineProtection");
        string baselineReadbackSha256 = ManifestInput.RequireSha256(
            data["baselineReadbackSha256"]);
        string baselineProtection = StrictJson.RequireString(
            data["baselineProtection"], 8);
        if (baselineReadbackSha256 != state.Manifest.BaselineSha256 ||
            baselineProtection != "On")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return new ExactBitLockerRollbackBinding(
            new ExactRollbackSelector(selectorElement),
            state.Manifest.RunId,
            state.ManifestSha256,
            state.Manifest.TargetScopeSha256,
            BindingDigests.SourceAndPackage(state.Manifest),
            baselineReadbackSha256,
            ManifestInput.RequireSha256(data["volumeIdentitySha256"]),
            baselineProtection,
            state.Manifest.SecurityBaseline.Clone());
    }

    internal void CreateDigestKeyAsset(ReadOnlySpan<byte> plaintextKey)
    {
        byte[] plaintextCopy = plaintextKey.ToArray();
        try
        {
            if (plaintextCopy.Length != DigestKeyPlaintextBytes)
            {
                throw new ReceiptException(Reason.InvalidRequest);
            }

            WithVerifiedActiveRun((_, runPath, _) =>
            {
                CreateDigestKeyAssetLocked(runPath, plaintextCopy);

                return true;
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextCopy);
        }
    }

    internal byte[] ReadDigestKeyAsset()
    {
        return WithVerifiedActiveRun((_, runPath, _) =>
        {
            byte[] protectedValue = ReadAsset(runPath, DigestKeyAssetName, ProtectedAssetMaximumBytes);
            byte[]? plaintext = null;
            try
            {
                plaintext = CurrentUserDpapi.Unprotect(protectedValue);
                if (plaintext.Length != DigestKeyPlaintextBytes)
                {
                    throw new ReceiptException(Reason.DpapiFailure);
                }

                return plaintext.ToArray();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(protectedValue);
                if (plaintext is not null)
                {
                    CryptographicOperations.ZeroMemory(plaintext);
                }
            }
        });
    }

    internal byte[] RecoverDigestKeyAsset()
    {
        return WithVerifiedActiveRun((_, runPath, _) =>
            RecoverDigestKeyAssetLocked(runPath));
    }

    internal void DeleteDigestKeyAsset()
    {
        WithVerifiedActiveRun((_, runPath, _) =>
        {
            byte[] protectedValue = ReadAsset(runPath, DigestKeyAssetName, ProtectedAssetMaximumBytes);
            byte[]? plaintext = null;
            try
            {
                plaintext = CurrentUserDpapi.Unprotect(protectedValue);
                if (plaintext.Length != DigestKeyPlaintextBytes)
                {
                    throw new ReceiptException(Reason.DpapiFailure);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(protectedValue);
                if (plaintext is not null)
                {
                    CryptographicOperations.ZeroMemory(plaintext);
                }
            }

            DeleteAsset(runPath, DigestKeyAssetName);
            return true;
        });
    }

    internal void CreateEndpointSelectorAsset(string deviceInstanceId, string publishedInf)
    {
        WithVerifiedActiveRun((runId, runPath, state) =>
        {
            EndpointSelectorAsset selector = ValidateEndpointSelector(
                new EndpointSelectorAsset(runId, deviceInstanceId, publishedInf),
                runId);
            if (!state.ActiveMutationIds.Contains("install-driver-package", StringComparer.Ordinal))
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }

            MatchEndpointSelectorToJournalWhenPresent(state, selector);
            CreateEndpointSelectorAssetLocked(runPath, selector);

            return true;
        });
    }

    private void CreateEndpointSelectorAssetLocked(
        string runPath,
        EndpointSelectorAsset selector)
    {
        byte[] canonical = StrictJson.Canonicalize(selector.ToJsonElement());
        try
        {
            if (canonical.Length <= 0 || canonical.Length > EndpointSelectorMaximumBytes)
            {
                throw new ReceiptException(Reason.InvalidRequest);
            }

            WriteAtomicAsset(runPath, SelectorAssetName, canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    internal EndpointSelectorAsset ReadEndpointSelectorAsset()
    {
        return WithVerifiedActiveRun((runId, runPath, state) =>
        {
            byte[] bytes = ReadAsset(runPath, SelectorAssetName, EndpointSelectorMaximumBytes);
            try
            {
                EndpointSelectorAsset selector = ParseEndpointSelector(bytes, runId);
                MatchEndpointSelectorToJournalWhenPresent(state, selector);
                return selector;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        });
    }

    internal void DeleteEndpointSelectorAsset()
    {
        WithVerifiedActiveRun((runId, runPath, state) =>
        {
            byte[] bytes = ReadAsset(runPath, SelectorAssetName, EndpointSelectorMaximumBytes);
            try
            {
                EndpointSelectorAsset selector = ParseEndpointSelector(bytes, runId);
                MatchEndpointSelectorToJournalWhenPresent(state, selector);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }

            DeleteAsset(runPath, SelectorAssetName);
            return true;
        });
    }

    internal ProtectedPackageWorkspaceLease CreateProtectedPackageWorkspace(
        ReadOnlySpan<byte> inf,
        ReadOnlySpan<byte> sys,
        ReadOnlySpan<byte> cat)
    {
        ValidateSignedPackageLengths(inf.Length, sys.Length, cat.Length);
        byte[]? infCopy = inf.ToArray();
        byte[]? sysCopy = sys.ToArray();
        byte[]? catCopy = cat.ToArray();
        FileStream? rootLock = null;
        FileStream? runLock = null;
        bool packageMayExist = false;
        try
        {
            if (!Directory.Exists(_root))
            {
                throw new ReceiptException(Reason.RunNotFound);
            }

            ValidateExistingRoot();
            rootLock = AcquireRootLock(create: false);
            string runId = DiscoverActiveRunIdLocked();
            string runPath = RunPath(runId);
            ValidateRunLockPreOpen(runPath);
            runLock = AcquireRunLock(runPath);
            JournalState state = LoadLocked(runPath);
            bool selectorPresent = state.RecoveryMutations.Single(
                static mutation => mutation.ForwardId == "create-signed-assets").SelectorPresent;
            if (state.Phase != ForwardPhase.SignedAssetsCompleted ||
                !state.ActiveMutationIds.Contains("create-signed-assets", StringComparer.Ordinal) ||
                selectorPresent)
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }

            ValidatePinnedPackageHashes(state.Manifest, infCopy, sysCopy, catCopy);
            string assetsPath = Path.Combine(runPath, AssetsName);
            string packagePath = Path.Combine(assetsPath, PackageAssetName);
            string stagingPath = Path.Combine(assetsPath, PackageStagingName);
            string deletePath = Path.Combine(assetsPath, PackageDeleteTombstoneName);
            if (Directory.Exists(packagePath) || File.Exists(packagePath) ||
                Directory.Exists(stagingPath) || File.Exists(stagingPath) ||
                Directory.Exists(deletePath) || File.Exists(deletePath))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }

            packageMayExist = true;
            Directory.CreateDirectory(packagePath);
            PathGuard.RequireNoReparse(packagePath);
            ProtectedAcl.ProtectDirectory(packagePath);
            WriteImmutable(Path.Combine(packagePath, PackageAssetFileNames[0]), infCopy);
            if (PackageCrashPoint == AtomicPackageCrashPoint.AfterFirstFileFlush)
            {
                PackageCrashPoint = AtomicPackageCrashPoint.None;
                throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
            }
            WriteImmutable(Path.Combine(packagePath, PackageAssetFileNames[1]), sysCopy);
            WriteImmutable(Path.Combine(packagePath, PackageAssetFileNames[2]), catCopy);
            ValidatePackageDirectoryEntries(packagePath, allowPartial: false);
            if (PackageCrashPoint == AtomicPackageCrashPoint.AfterInitialPackageComplete)
            {
                PackageCrashPoint = AtomicPackageCrashPoint.None;
                throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
            }

            ProtectedPackageWorkspaceLease lease = new(
                Path.Combine(packagePath, PackageAssetFileNames[0]),
                Path.Combine(packagePath, PackageAssetFileNames[1]),
                Path.Combine(packagePath, PackageAssetFileNames[2]),
                rootLock,
                runLock,
                _packageLeaseAuthority,
                runPath,
                infCopy,
                canonicalInf => InspectProtectedPackageCandidate(packagePath, canonicalInf));
            rootLock = null;
            runLock = null;
            infCopy = null;
            return lease;
        }
        catch (ReceiptException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException)
        {
            throw new ReceiptException(
                Reason.StorageFailure,
                receiptStoreMutated: packageMayExist);
        }
        finally
        {
            runLock?.Dispose();
            rootLock?.Dispose();
            if (infCopy is not null)
            {
                CryptographicOperations.ZeroMemory(infCopy);
            }
            if (sysCopy is not null)
            {
                CryptographicOperations.ZeroMemory(sysCopy);
            }
            if (catCopy is not null)
            {
                CryptographicOperations.ZeroMemory(catCopy);
            }
        }
    }

    internal ProtectedSignedPackageLease CommitProtectedPackageWorkspace(
        ProtectedPackageWorkspaceLease workspace,
        string evidenceSha256)
    {
        ArgumentNullException.ThrowIfNull(workspace);
        if (!ContractPatterns.IsSha256(evidenceSha256))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        string exactEvidenceSha256 = evidenceSha256;
        if (!Directory.Exists(_root))
        {
            throw new ReceiptException(Reason.RunNotFound);
        }

        ValidateExistingRoot();
        string runId = DiscoverActiveRunIdLocked();
        string runPath = RunPath(runId);
        return workspace.CommitWithOwner(
            _packageLeaseAuthority,
            runPath,
            (infPath, sysPath, catPath, rootLock, runLock) => CommitPackageLocked(
                runId,
                runPath,
                infPath,
                sysPath,
                catPath,
                rootLock,
                runLock,
                exactEvidenceSha256));
    }

    internal ProtectedSignedPackageLease AcquireSignedPackageCustody()
    {
        FileStream? rootLock = null;
        FileStream? runLock = null;
        PackageFileCustody? custody = null;
        try
        {
            if (!Directory.Exists(_root))
            {
                throw new ReceiptException(Reason.RunNotFound);
            }

            ValidateExistingRoot();
            rootLock = AcquireRootLock(create: false);
            string runId = DiscoverActiveRunIdLocked();
            string runPath = RunPath(runId);
            ValidateRunLockPreOpen(runPath);
            runLock = AcquireRunLock(runPath);
            JournalState state = LoadLocked(runPath);
            MutationSelectorFacts facts = state.ReadMutationSelectorFacts("create-signed-assets");
            if (facts.PartialRealization || facts.SignedAssetState != "present" ||
                !state.ActiveMutationIds.Contains("create-signed-assets", StringComparer.Ordinal))
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }

            string packagePath = Path.Combine(runPath, AssetsName, PackageAssetName);
            custody = OpenPackageFileCustody(packagePath, state.Manifest.PackageSha256["inf"]);
            RequireCustodyMatchesSelector(custody, facts, Reason.UnsafeStorage);
            ValidatePackageDirectoryEntries(packagePath, allowPartial: false);
            if (!custody.ConfirmCurrent())
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }

            ProtectedSignedPackageLease result = custody.Transfer(
                rootLock,
                runLock,
                _packageLeaseAuthority,
                runPath);
            custody = null;
            rootLock = null;
            runLock = null;
            return result;
        }
        finally
        {
            custody?.Dispose();
            runLock?.Dispose();
            rootLock?.Dispose();
        }
    }

    internal RecoverySnapshot RecordInstalledDriverPackage(
        ProtectedSignedPackageLease packageLease,
        InstalledDriverPackageReadbackV2 readback,
        string evidenceSha256,
        bool pass)
    {
        ArgumentNullException.ThrowIfNull(packageLease);
        ArgumentNullException.ThrowIfNull(readback);
        if (!ContractPatterns.IsSha256(evidenceSha256))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        return packageLease.RecordInstalledDriverPackageWithOwner(
            _packageLeaseAuthority,
            (runPath, infSha256, sysSha256, catSha256) =>
                RecordInstalledDriverPackageLocked(
                    runPath,
                    infSha256,
                    sysSha256,
                    catSha256,
                    readback,
                    evidenceSha256,
                    pass));
    }

    private RecoverySnapshot RecordInstalledDriverPackageLocked(
        string runPath,
        string infSha256,
        string sysSha256,
        string catSha256,
        InstalledDriverPackageReadbackV2 readback,
        string evidenceSha256,
        bool pass)
    {
        if (!Directory.Exists(_root))
        {
            throw new ReceiptException(Reason.RunNotFound);
        }

        ValidateExistingRoot();
        string runId = Path.GetFileName(runPath);
        if (!ContractPatterns.IsUuidV4(runId) ||
            !StringComparer.Ordinal.Equals(RunPath(runId), Path.GetFullPath(runPath)))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        ValidateRootEntries(runId);
        ValidateRunLockPreOpen(runPath);

        EndpointSelectorAsset endpointSelector = ValidateEndpointSelector(
            new EndpointSelectorAsset(
                runId,
                readback.DeviceInstanceId,
                readback.PublishedInf),
            runId);

        (JournalState state, List<VerifiedRecord> records, byte[] key) =
            LoadLockedWithKey(runPath);
        try
        {
            RequireInstalledDriverPackageContext(
                state,
                readback,
                infSha256,
                sysSha256,
                catSha256,
                allowInstallSelectorPhase: pass,
                requireExpectedIdentity: pass);

            if (state.Phase == ForwardPhase.PackageCompleted)
            {
                EnsureEndpointSelectorAssetLocked(
                    runId,
                    runPath,
                    state,
                    endpointSelector,
                    allowCreate: true);
                JsonElement mutationCompleted =
                    CreateInstalledDriverPackageMutationCompletedPayload(
                        state,
                        readback,
                        evidenceSha256,
                        pass);
                AppendLocked(
                    runPath,
                    key,
                    state,
                    records,
                    new AppendRequest(runId, "mutation-complete", mutationCompleted));
            }
            else if (!pass || state.Phase != ForwardPhase.InstallSelector)
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        (state, records, key) = LoadLockedWithKey(runPath);
        try
        {
            if (!pass)
            {
                if (state.Phase != ForwardPhase.Rollback ||
                    !state.FailureRecorded)
                {
                    throw new ReceiptException(Reason.JournalInvalid);
                }
                EnsureEndpointSelectorAssetLocked(
                    runId,
                    runPath,
                    state,
                    endpointSelector,
                    allowCreate: false);
                return BuildRecoverySnapshotLocked(runId, runPath, state);
            }

            RequireInstalledDriverPackageContext(
                state,
                readback,
                infSha256,
                sysSha256,
                catSha256,
                allowInstallSelectorPhase: true,
                requireExpectedIdentity: true);
            if (state.Phase != ForwardPhase.InstallSelector)
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }
            EnsureEndpointSelectorAssetLocked(
                runId,
                runPath,
                state,
                endpointSelector,
                allowCreate: false);
            JsonElement installSelector = CreateInstallSelectorPayload(
                state,
                endpointSelector,
                readback.InstalledInfSha256);
            AppendLocked(
                runPath,
                key,
                state,
                records,
                new AppendRequest(runId, "install-selector", installSelector));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        JournalState finalState = LoadLocked(runPath);
        if (finalState.Phase != ForwardPhase.ProbeOne)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
        return BuildRecoverySnapshotLocked(runId, runPath, finalState);
    }

    private void EnsureEndpointSelectorAssetLocked(
        string runId,
        string runPath,
        JournalState state,
        EndpointSelectorAsset expected,
        bool allowCreate)
    {
        string path = Path.Combine(runPath, AssetsName, SelectorAssetName);
        if (!File.Exists(path))
        {
            if (!allowCreate || Directory.Exists(path))
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }
            CreateEndpointSelectorAssetLocked(runPath, expected);
        }

        byte[] bytes = ReadAsset(runPath, SelectorAssetName, EndpointSelectorMaximumBytes);
        try
        {
            EndpointSelectorAsset actual = ParseEndpointSelector(bytes, runId);
            if (actual != expected)
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }
            MatchEndpointSelectorToJournalWhenPresent(state, actual);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static void RequireInstalledDriverPackageContext(
        JournalState state,
        InstalledDriverPackageReadbackV2 readback,
        string infSha256,
        string sysSha256,
        string catSha256,
        bool allowInstallSelectorPhase,
        bool requireExpectedIdentity)
    {
        if (state.Phase != ForwardPhase.PackageCompleted &&
            (!allowInstallSelectorPhase || state.Phase != ForwardPhase.InstallSelector) ||
            !state.ActiveMutationIds.Contains("create-signed-assets", StringComparer.Ordinal) ||
            !state.ActiveMutationIds.Contains("create-root-device", StringComparer.Ordinal) ||
            !state.ActiveMutationIds.Contains("install-driver-package", StringComparer.Ordinal) ||
            !ContractPatterns.IsSha256(readback.InstalledInfSha256) ||
            !ContractPatterns.IsPublishedInf(readback.PublishedInf) ||
            !ContractPatterns.IsDriverProviderReadback(readback.Provider) ||
            !ContractPatterns.IsOriginalInfReadback(readback.OriginalInf) ||
            (requireExpectedIdentity &&
                (!string.Equals(readback.Provider, "Fukamin Lab", StringComparison.Ordinal) ||
                 !string.Equals(
                     readback.OriginalInf,
                     "VirtualAudioCable.inf",
                     StringComparison.Ordinal))))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        MutationSelectorFacts signedAssets = state.ReadMutationSelectorFacts(
            "create-signed-assets");
        MutationSelectorFacts rootDevice = state.ReadMutationSelectorFacts(
            "create-root-device");
        if (signedAssets.PartialRealization ||
            !string.Equals(signedAssets.SignedInfSha256, infSha256, StringComparison.Ordinal) ||
            !string.Equals(signedAssets.SignedSysSha256, sysSha256, StringComparison.Ordinal) ||
            !string.Equals(signedAssets.SignedCatSha256, catSha256, StringComparison.Ordinal) ||
            !string.Equals(
                rootDevice.DeviceInstanceId,
                readback.DeviceInstanceId,
                StringComparison.Ordinal))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        bool packageSelectorExpected = state.Phase == ForwardPhase.InstallSelector;
        if (!packageSelectorExpected)
        {
            if (state.TryReadExactMutationSelector("install-driver-package", out _))
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }
            return;
        }

        MutationSelectorFacts installedPackage = state.ReadMutationSelectorFacts(
            "install-driver-package");
        if (!string.Equals(
                installedPackage.DeviceInstanceId,
                readback.DeviceInstanceId,
                StringComparison.Ordinal) ||
            !string.Equals(
                installedPackage.PublishedInf,
                readback.PublishedInf,
                StringComparison.Ordinal) ||
            !string.Equals(
                installedPackage.InstalledInfSha256,
                readback.InstalledInfSha256,
                StringComparison.Ordinal))
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
    }

    private static JsonElement CreateInstalledDriverPackageMutationCompletedPayload(
        JournalState state,
        InstalledDriverPackageReadbackV2 readback,
        string evidenceSha256,
        bool pass)
    {
        JsonElement selector = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.RollbackSelectorSchema,
            ["runId"] = state.Manifest.RunId,
            ["manifestSha256"] = state.ManifestSha256,
            ["forwardId"] = "install-driver-package",
            ["inverseId"] = "delete-driver-package",
            ["targetScopeSha256"] = state.Manifest.TargetScopeSha256,
            ["sourceAndPackageBindingSha256"] =
                BindingDigests.SourceAndPackage(state.Manifest),
            ["selectorType"] = "driver-package",
            ["selectorData"] = new Dictionary<string, object?>
            {
                ["deviceInstanceId"] = readback.DeviceInstanceId,
                ["publishedInf"] = readback.PublishedInf,
                ["provider"] = readback.Provider,
                ["originalInf"] = readback.OriginalInf,
                ["installedInfSha256"] = readback.InstalledInfSha256,
            },
        });
        string selectorSha256 = CanonicalObjectSha256(selector);
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = "install-driver-package",
            ["inverseId"] = "delete-driver-package",
            ["selectorSha256"] = selectorSha256,
            ["selector"] = selector,
            ["evidenceSha256"] = evidenceSha256,
            ["pass"] = pass,
        });
    }

    private static JsonElement CreateInstallSelectorPayload(
        JournalState state,
        EndpointSelectorAsset selector,
        string installedInfSha256)
    {
        JsonElement exact = selector.ToJsonElement();
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["selectorSha256"] = CanonicalObjectSha256(exact),
            ["selector"] = exact,
            ["deviceInstanceSha256"] = BindingDigests.Utf8(selector.DeviceInstanceId),
            ["publishedInfSha256"] = BindingDigests.Utf8(selector.PublishedInf),
            ["installedInfSha256"] = installedInfSha256,
            ["sourceAndPackageBindingSha256"] =
                BindingDigests.SourceAndPackage(state.Manifest),
            ["pass"] = true,
        });
    }

    private static string CanonicalObjectSha256(JsonElement value)
    {
        byte[] canonical = StrictJson.Canonicalize(value);
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private ProtectedSignedPackageLease CommitPackageLocked(
        string runId,
        string runPath,
        string infPath,
        string sysPath,
        string catPath,
        FileStream rootLock,
        FileStream runLock,
        string evidenceSha256)
    {
        string packagePath = Path.Combine(runPath, AssetsName, PackageAssetName);
        if (!string.Equals(
                infPath,
                Path.Combine(packagePath, PackageAssetFileNames[0]),
                StringComparison.Ordinal) ||
            !string.Equals(
                sysPath,
                Path.Combine(packagePath, PackageAssetFileNames[1]),
                StringComparison.Ordinal) ||
            !string.Equals(
                catPath,
                Path.Combine(packagePath, PackageAssetFileNames[2]),
                StringComparison.Ordinal))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        (JournalState state, List<VerifiedRecord> records, byte[] key) =
            LoadLockedWithKey(runPath);
        PackageFileCustody? custody = null;
        try
        {
            bool selectorPresent = state.RecoveryMutations.Single(
                static mutation => mutation.ForwardId == "create-signed-assets").SelectorPresent;
            if (state.Manifest.RunId != runId ||
                state.Phase != ForwardPhase.SignedAssetsCompleted ||
                !state.ActiveMutationIds.Contains("create-signed-assets", StringComparer.Ordinal) ||
                selectorPresent)
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }

            custody = OpenPackageFileCustody(
                packagePath,
                state.Manifest.PackageSha256["inf"]);
            PackageCommitInjection?.Invoke(
                PackageCommitInjectionPoint.BeforeSelectorAppend,
                infPath,
                sysPath,
                catPath);
            if (!custody.ConfirmCurrent())
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }

            JsonElement payload = CreateSignedPackageMutationCompletedPayload(
                state,
                custody,
                evidenceSha256);
            AppendLocked(
                runPath,
                key,
                state,
                records,
                new AppendRequest(runId, "mutation-complete", payload));

            PackageCommitInjection?.Invoke(
                PackageCommitInjectionPoint.AfterSelectorAppend,
                infPath,
                sysPath,
                catPath);
            if (PackageCrashPoint == AtomicPackageCrashPoint.AfterDurableSelectorAppend)
            {
                PackageCrashPoint = AtomicPackageCrashPoint.None;
                throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
            }

            ValidatePackageDirectoryEntries(packagePath, allowPartial: false);
            if (!custody.ConfirmCurrent())
            {
                throw new ReceiptException(
                    Reason.StorageFailure,
                    receiptStoreMutated: true);
            }
            if (PackageCrashPoint == AtomicPackageCrashPoint.AfterCustodyConfirmation)
            {
                PackageCrashPoint = AtomicPackageCrashPoint.None;
                throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
            }

            ProtectedSignedPackageLease result = custody.Transfer(
                rootLock,
                runLock,
                _packageLeaseAuthority,
                runPath);
            custody = null;
            return result;
        }
        finally
        {
            custody?.Dispose();
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static JsonElement CreateSignedPackageMutationCompletedPayload(
        JournalState state,
        PackageFileCustody custody,
        string evidenceSha256)
    {
        JsonElement selector = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.RollbackSelectorSchema,
            ["runId"] = state.Manifest.RunId,
            ["manifestSha256"] = state.ManifestSha256,
            ["forwardId"] = "create-signed-assets",
            ["inverseId"] = "remove-signed-assets",
            ["targetScopeSha256"] = state.Manifest.TargetScopeSha256,
            ["sourceAndPackageBindingSha256"] = BindingDigests.SourceAndPackage(state.Manifest),
            ["selectorType"] = "signed-assets",
            ["selectorData"] = new Dictionary<string, object?>
            {
                ["canonicalPackageBindingSha256"] = BindingDigests.Package(state.Manifest),
                ["signedInfSha256"] = custody.InfSha256,
                ["signedSysSha256"] = custody.SysSha256,
                ["signedCatSha256"] = custody.CatSha256,
            },
        });
        byte[] canonical = StrictJson.Canonicalize(selector);
        string selectorSha256;
        try
        {
            selectorSha256 = StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }

        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = "create-signed-assets",
            ["inverseId"] = "remove-signed-assets",
            ["selectorSha256"] = selectorSha256,
            ["selector"] = selector,
            ["evidenceSha256"] = evidenceSha256,
            ["pass"] = true,
        });
    }

    private static PackageFileCustody OpenPackageFileCustody(
        string packagePath,
        string expectedInfSha256)
    {
        ValidatePackageDirectoryEntries(packagePath, allowPartial: false);
        PackageFileCustody? custody = null;
        try
        {
            custody = new PackageFileCustody(
                Path.Combine(packagePath, PackageAssetFileNames[0]),
                Path.Combine(packagePath, PackageAssetFileNames[1]),
                Path.Combine(packagePath, PackageAssetFileNames[2]));
            ValidatePackageDirectoryEntries(packagePath, allowPartial: false);
            if (custody.InfSha256 != expectedInfSha256 || !custody.ConfirmCurrent())
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            PackageFileCustody result = custody;
            custody = null;
            return result;
        }
        finally
        {
            custody?.Dispose();
        }
    }

    private static void RequireCustodyMatchesSelector(
        PackageFileCustody custody,
        MutationSelectorFacts facts,
        Reason reason)
    {
        if (custody.InfSha256 != facts.SignedInfSha256 ||
            custody.SysSha256 != facts.SignedSysSha256 ||
            custody.CatSha256 != facts.SignedCatSha256)
        {
            throw new ReceiptException(reason);
        }
    }

    private static string ValidateAndReadSignedPackageState(
        string packagePath,
        string stagingPath,
        string deletePath,
        JournalState state)
    {
        bool packageExists = Directory.Exists(packagePath);
        bool stagingExists = Directory.Exists(stagingPath);
        bool deleteExists = Directory.Exists(deletePath);
        if (new[] { packageExists, stagingExists, deleteExists }.Count(static value => value) > 1 ||
            File.Exists(packagePath) || File.Exists(stagingPath) || File.Exists(deletePath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        if (deleteExists)
        {
            ValidateOwnedPackageDirectoryForRollback(deletePath);
            return "delete-pending";
        }

        bool selectorPresent = state.RecoveryMutations.Single(
            static mutation => mutation.ForwardId == "create-signed-assets").SelectorPresent;
        if (!packageExists && !stagingExists)
        {
            return "absent";
        }
        string path = packageExists ? packagePath : stagingPath;
        if (!selectorPresent)
        {
            if (state.Phase != ForwardPhase.SignedAssetsCompleted ||
                !state.ActiveMutationIds.Contains("create-signed-assets", StringComparer.Ordinal))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            ValidatePackageDirectoryEntries(
                path,
                allowPartial: true,
                allowEmptyFiles: true);
            return "staging";
        }
        if (!packageExists)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        MutationSelectorFacts facts = state.ReadMutationSelectorFacts("create-signed-assets");
        ValidatePartialSignedPackageDirectory(
            packagePath,
            facts,
            allowDeletedSubset: false,
            allowFullSelectorStagingSubset: false);
        return facts.SignedAssetState ?? throw new ReceiptException(Reason.JournalInvalid);
    }

    internal PartialSignedPackageRealizationV2 InspectPartialSignedPackageRealization()
    {
        return WithVerifiedActiveRun((_, runPath, state) =>
        {
            string assetsPath = Path.Combine(runPath, AssetsName);
            string finalPath = Path.Combine(assetsPath, PackageAssetName);
            string stagingPath = Path.Combine(assetsPath, PackageStagingName);
            string deletePath = Path.Combine(assetsPath, PackageDeleteTombstoneName);
            if (Directory.Exists(deletePath) || File.Exists(deletePath))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }

            bool selectorPresent = state.RecoveryMutations.Single(
                static mutation => mutation.ForwardId == "create-signed-assets").SelectorPresent;
            if (!selectorPresent &&
                (state.Phase != ForwardPhase.SignedAssetsCompleted ||
                 !state.ActiveMutationIds.Contains("create-signed-assets", StringComparer.Ordinal)))
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }

            bool packageExists = Directory.Exists(finalPath);
            bool legacyStagingExists = Directory.Exists(stagingPath);
            if (packageExists && legacyStagingExists)
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            if (!packageExists && !legacyStagingExists)
            {
                if (File.Exists(finalPath) || File.Exists(stagingPath))
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }
                if (selectorPresent)
                {
                    MutationSelectorFacts facts = state.ReadMutationSelectorFacts(
                        "create-signed-assets");
                    if (facts.SignedAssetState != "absent" ||
                        facts.SignedInfSha256 is not null ||
                        facts.SignedSysSha256 is not null ||
                        facts.SignedCatSha256 is not null)
                    {
                        throw new ReceiptException(Reason.UnsafeStorage);
                    }
                }
                return new PartialSignedPackageRealizationV2(
                    PartialSignedPackageStateV2.Absent, null, null, null);
            }

            if (selectorPresent && !packageExists)
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            string path = packageExists ? finalPath : stagingPath;
            ValidatePackageDirectoryEntries(
                path,
                allowPartial: true,
                allowEmptyFiles: true);
            PartialSignedPackageStateV2 realizationState = PartialSignedPackageStateV2.Staging;
            if (selectorPresent)
            {
                MutationSelectorFacts facts = state.ReadMutationSelectorFacts(
                    "create-signed-assets");
                ValidatePartialSignedPackageDirectory(
                    path,
                    facts,
                    allowDeletedSubset: false,
                    allowFullSelectorStagingSubset: false);
                realizationState = facts.SignedAssetState switch
                {
                    "absent" => PartialSignedPackageStateV2.Absent,
                    "staging" => PartialSignedPackageStateV2.Staging,
                    "present" => PartialSignedPackageStateV2.Present,
                    _ => throw new ReceiptException(Reason.JournalInvalid),
                };
            }

            PartialSignedPackageRealizationV2 realization = ReadPartialPackageRealization(
                path,
                realizationState);
            return realization;
        });
    }

    internal SignedPackageAsset ReadSignedPackageAsset()
    {
        return WithVerifiedActiveRun((_, runPath, state) =>
            ReadSignedPackageDirectory(
                Path.Combine(runPath, AssetsName, PackageAssetName),
                state,
                Reason.StorageFailure));
    }

    internal void DeleteSignedPackageAsset()
    {
        WithVerifiedActiveRun((_, runPath, state) =>
        {
            bool signedAssetsActive = state.ActiveMutationIds.Contains(
                "create-signed-assets", StringComparer.Ordinal);
            bool rollbackAttemptPending = state.PendingRollbackAttempts.Contains(
                "remove-signed-assets", StringComparer.Ordinal);
            if ((signedAssetsActive && !rollbackAttemptPending) ||
                (!signedAssetsActive && rollbackAttemptPending))
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }
            state.ReadMutationSelectorFacts("create-signed-assets");
            string assetsPath = Path.Combine(runPath, AssetsName);
            string packagePath = Path.Combine(assetsPath, PackageAssetName);
            string stagingPath = Path.Combine(assetsPath, PackageStagingName);
            string tombstonePath = Path.Combine(assetsPath, PackageDeleteTombstoneName);
            if (Directory.Exists(packagePath))
            {
                if (Directory.Exists(stagingPath) || File.Exists(stagingPath) ||
                    Directory.Exists(tombstonePath) || File.Exists(tombstonePath))
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }
                ValidateOwnedPackageDirectoryForRollback(packagePath);
                AtomicFile.MoveNoReplaceWriteThrough(packagePath, tombstonePath);
                PathGuard.RequireNoReparse(tombstonePath);
                ProtectedAcl.VerifyDirectory(tombstonePath);
                if (PackageCrashPoint == AtomicPackageCrashPoint.AfterDeleteTombstoneRename)
                {
                    PackageCrashPoint = AtomicPackageCrashPoint.None;
                    throw new ReceiptException(Reason.StorageFailure);
                }
            }
            else if (File.Exists(packagePath))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            else if (Directory.Exists(stagingPath))
            {
                if (File.Exists(stagingPath) || Directory.Exists(tombstonePath) ||
                    File.Exists(tombstonePath))
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }
                ValidateOwnedPackageDirectoryForRollback(stagingPath);
                AtomicFile.MoveNoReplaceWriteThrough(stagingPath, tombstonePath);
                PathGuard.RequireNoReparse(tombstonePath);
                ProtectedAcl.VerifyDirectory(tombstonePath);
                if (PackageCrashPoint == AtomicPackageCrashPoint.AfterDeleteTombstoneRename)
                {
                    PackageCrashPoint = AtomicPackageCrashPoint.None;
                    throw new ReceiptException(Reason.StorageFailure);
                }
            }
            else if (File.Exists(stagingPath))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }

            if (!Directory.Exists(tombstonePath) && !File.Exists(tombstonePath))
            {
                return true;
            }
            if (!Directory.Exists(tombstonePath) || File.Exists(tombstonePath))
            {
                throw new ReceiptException(Reason.StorageFailure);
            }
            ValidateOwnedPackageDirectoryForRollback(tombstonePath);
            DeleteResumablePackageDirectory(tombstonePath);
            if (Directory.Exists(packagePath) || File.Exists(packagePath) ||
                Directory.Exists(stagingPath) || File.Exists(stagingPath) ||
                Directory.Exists(tombstonePath) || File.Exists(tombstonePath))
            {
                throw new ReceiptException(Reason.StorageFailure);
            }
            Action? afterDelete = _afterSignedPackageDeleteForSelfTest;
            _afterSignedPackageDeleteForSelfTest = null;
            afterDelete?.Invoke();
            return true;
        });
    }

    private T WithVerifiedActiveRun<T>(Func<string, string, JournalState, T> action)
    {
        if (!Directory.Exists(_root))
        {
            throw new ReceiptException(Reason.RunNotFound);
        }

        ValidateExistingRoot();
        using FileStream rootLock = AcquireRootLock(create: false);
        string runId = DiscoverActiveRunIdLocked();
        string runPath = RunPath(runId);
        ValidateRunLockPreOpen(runPath);
        using FileStream runLock = AcquireRunLock(runPath);
        JournalState state = LoadLocked(runPath);
        return action(runId, runPath, state);
    }

    private T WithVerifiedActiveRunAndRecords<T>(
        Func<string, string, JournalState, List<VerifiedRecord>, T> action)
    {
        if (!Directory.Exists(_root))
        {
            throw new ReceiptException(Reason.RunNotFound);
        }

        ValidateExistingRoot();
        using FileStream rootLock = AcquireRootLock(create: false);
        string runId = DiscoverActiveRunIdLocked();
        string runPath = RunPath(runId);
        ValidateRunLockPreOpen(runPath);
        using FileStream runLock = AcquireRunLock(runPath);
        (JournalState state, List<VerifiedRecord> records, byte[] key) =
            LoadLockedWithKey(runPath);
        try
        {
            return action(runId, runPath, state, records);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static PrivacySafeFinalEvidence BuildPrivacySafeFinalEvidence(
        JournalState state,
        List<VerifiedRecord> records)
    {
        if (!state.Sealed || !state.SealPassed || !state.FinalRestorationRecorded ||
            !state.ReceiptIndexRecorded || state.TrialIndex != TrialMatrix.All.Count ||
            !state.InstallWindowStarted || !state.InstallWindowCompleted ||
            state.RestorationRequired || records.Count == 0)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        VerifiedRecord finalRestoration = records.SingleOrDefault(
            static record => record.Record.Kind == "final-restoration") ??
            throw new ReceiptException(Reason.JournalInvalid);
        VerifiedRecord receiptIndex = records.SingleOrDefault(
            static record => record.Record.Kind == "receipt-index") ??
            throw new ReceiptException(Reason.JournalInvalid);
        VerifiedRecord seal = records.SingleOrDefault(
            static record => record.Record.Kind == "seal") ??
            throw new ReceiptException(Reason.JournalInvalid);
        if (!ReferenceEquals(seal, records[^1]) ||
            seal.Record.Sequence != records.Count - 1)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        return FinalEvidenceCodec.Create(
            proofComplete: true,
            restorationVerified: true,
            receiptIndexVerified: true,
            sealedState: true,
            sealPassed: true,
            state.Manifest.ApprovedPinSetSha256,
            state.Manifest.ProofPlanSha256,
            state.ManifestSha256,
            records[^1].FullSha256,
            receiptIndex.FullSha256,
            finalRestoration.FullSha256,
            seal.FullSha256,
            records.Count,
            state.TrialIndex);
    }

    private CleanupIntent CreateCleanupIntent()
    {
        return WithVerifiedActiveRunAndRecords((runId, _, state, records) =>
        {
            PrivacySafeFinalEvidence evidence = BuildPrivacySafeFinalEvidence(state, records);
            CleanupIntent intent = BuildCleanupIntent(runId, evidence);
            byte[] bytes = StrictJson.Canonicalize(CleanupIntentElement(intent));
            try
            {
                if (bytes.Length <= 0 || bytes.Length > CleanupIntentMaximumBytes)
                {
                    throw new ReceiptException(Reason.StorageFailure);
                }
                string path = Path.Combine(_root, CleanupIntentName);
                if (File.Exists(path) || Directory.Exists(path))
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }
                WriteImmutable(path, bytes);
                return intent;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        });
    }

    private CleanupIntent ReadCleanupIntent(string rootPath, bool verifyCompleteJournal)
    {
        string exactRoot = Path.GetFullPath(rootPath);
        if (!StringComparer.OrdinalIgnoreCase.Equals(exactRoot, _root) &&
            !StringComparer.OrdinalIgnoreCase.Equals(exactRoot, RootCleanupTombstonePath()))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        PathGuard.RequireNoReparseComponents(exactRoot);
        ProtectedAcl.VerifyDirectory(exactRoot);
        string rootLockPath = Path.Combine(exactRoot, RootLockName);
        if (!File.Exists(rootLockPath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        PathGuard.RequireNoReparse(rootLockPath);
        ProtectedAcl.VerifyFile(rootLockPath);
        using FileStream rootLock = AcquireLock(rootLockPath, create: false);
        CleanupIntent intent = ReadCleanupIntentFile(Path.Combine(exactRoot, CleanupIntentName));
        ValidateCleanupRootEntries(exactRoot, intent.RunId, allowMissingRun: !verifyCompleteJournal);
        string runPath = Path.Combine(exactRoot, intent.RunId);
        bool completeRun = Directory.Exists(runPath) && RunLayoutNamesAreComplete(runPath);
        if (verifyCompleteJournal && !completeRun)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
        if (completeRun)
        {
            ValidateRunLockPreOpen(runPath);
            using FileStream runLock = AcquireRunLock(runPath);
            (JournalState state, List<VerifiedRecord> records, byte[] key) =
                LoadLockedWithKey(runPath);
            try
            {
                PrivacySafeFinalEvidence journalEvidence =
                    BuildPrivacySafeFinalEvidence(state, records);
                RequireSameFinalEvidence(intent.FinalEvidence, journalEvidence);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
        return intent;
    }

    private static CleanupIntent ReadCleanupIntentFile(string path)
    {
        if (!File.Exists(path) || Directory.Exists(path))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        PathGuard.RequireNoReparse(path);
        ProtectedAcl.VerifyFile(path);
        byte[] bytes = ReadBounded(path, CleanupIntentMaximumBytes);
        try
        {
            using JsonDocument document = StrictJson.Parse(bytes);
            byte[] canonical = StrictJson.Canonicalize(document.RootElement);
            try
            {
                if (!bytes.AsSpan().SequenceEqual(canonical))
                {
                    throw new ReceiptException(Reason.JournalInvalid);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(canonical);
            }

            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                document.RootElement,
                "schema",
                "runId",
                "rootBindingSha256",
                "finalEvidence");
            if (StrictJson.RequireString(value["schema"], 64) != CleanupIntentSchema)
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }
            string runId = StrictJson.RequireString(value["runId"], 36);
            if (!ContractPatterns.IsUuidV4(runId))
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }
            PrivacySafeFinalEvidence evidence = FinalEvidenceCodec.Parse(value["finalEvidence"]);
            CleanupIntent intent = BuildCleanupIntent(runId, evidence);
            if (ManifestInput.RequireSha256(value["rootBindingSha256"]) !=
                intent.RootBindingSha256)
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }
            return intent;
        }
        catch (ReceiptException exception) when (exception.Reason == Reason.InvalidRequest)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static CleanupIntent BuildCleanupIntent(
        string runId,
        PrivacySafeFinalEvidence evidence)
    {
        JsonElement binding = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["ownerSidSha256"] = ProtectedAcl.CurrentOwnerSidSha256(),
            ["manifestSha256"] = evidence.ManifestSha256,
            ["finalEvidenceSha256"] = evidence.FinalEvidenceSha256,
        });
        return new CleanupIntent(
            runId,
            ManifestV2.DomainSha256("WVAC_PROTECTED_SEALED_CLEANUP_ROOT_BINDING_V2", binding),
            evidence);
    }

    private void PrepareInitializationRootV4(
        ConsumedGrantInitializationBindingV4 binding,
        byte[] manifestBytes)
    {
        ValidateProductionRoot();
        ValidateInitializationBindingV4(binding);
        string? parent = Directory.GetParent(_root)?.FullName;
        if (parent is null)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        PathGuard.RequireNoReparseComponents(parent);
        if (File.Exists(parent))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        if (Directory.Exists(parent))
        {
            ProtectedAcl.VerifyDirectory(parent);
        }
        else
        {
            Directory.CreateDirectory(parent);
            PathGuard.RequireNoReparseComponents(parent);
            ProtectedAcl.ProtectDirectory(parent);
        }
        if (Directory.Exists(_root) || File.Exists(_root) ||
            Directory.Exists(RootCleanupTombstonePath()) ||
            File.Exists(RootCleanupTombstonePath()) ||
            Directory.Exists(IncompleteInitializationTombstonePath()) ||
            File.Exists(IncompleteInitializationTombstonePath()) ||
            FindInitializationSiblingEntriesV4(InitializationStagingSuffixV4).Length != 0 ||
            FindInitializationSiblingEntriesV4(
                IncompleteInitializationTombstoneSuffixV4 + "-").Length != 0)
        {
            throw new ReceiptException(Reason.RunAlreadyExists);
        }

        string stagingPath = InitializationStagingPathV4(binding.GrantId);
        Directory.CreateDirectory(stagingPath);
        PathGuard.RequireNoReparseComponents(stagingPath);
        if (InitializationIntentCrashPointV4 ==
            InitializationIntentCrashPointV4.AfterStagingDirectoryCreate)
        {
            InitializationIntentCrashPointV4 = InitializationIntentCrashPointV4.None;
            throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
        }
        ProtectedAcl.ProtectDirectory(stagingPath);

        CreateEmptyFile(Path.Combine(stagingPath, RootLockName));
        WriteInitializationIntentV4(stagingPath, binding, manifestBytes);
        ValidateInitializationStagingV4(stagingPath, binding.GrantId);
        AtomicFile.MoveNoReplaceWriteThrough(stagingPath, _root);
        PathGuard.RequireNoReparseComponents(_root);
        ProtectedAcl.VerifyDirectory(_root);
        ValidateInitializationContainerV4(_root, allowCleanupProgress: false);
        if (InitializationIntentCrashPointV4 ==
            InitializationIntentCrashPointV4.AfterStagingRename)
        {
            InitializationIntentCrashPointV4 = InitializationIntentCrashPointV4.None;
            throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
        }
    }

    private string[] FindInitializationSiblingEntriesV4(string suffix)
    {
        string? parent = Path.GetDirectoryName(_root);
        if (parent is null || !Directory.Exists(parent) || File.Exists(parent))
        {
            return [];
        }
        string prefix = Path.GetFileName(_root) + suffix;
        return Directory.GetFileSystemEntries(parent)
            .Where(entry => Path.GetFileName(entry).StartsWith(
                prefix,
                StringComparison.OrdinalIgnoreCase))
            .ToArray();
    }

    private static void ValidateInitializationStagingV4(
        string stagingPath,
        string expectedGrantId)
    {
        PathGuard.RequireNoReparseComponents(stagingPath);
        ProtectedAcl.VerifyDirectory(stagingPath);
        string expectedLeaf = Path.GetFileName(stagingPath);
        if (!expectedLeaf.EndsWith(expectedGrantId, StringComparison.OrdinalIgnoreCase))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        string[] entries = Directory.GetFileSystemEntries(stagingPath);
        if (entries.Length > 2)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        foreach (string entry in entries)
        {
            string name = Path.GetFileName(entry);
            if (Directory.Exists(entry) ||
                name is not (RootLockName or InitializationIntentV4Name or
                    InitializationIntentTempV4Name))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            PathGuard.RequireNoReparse(entry);
        }
        if (File.Exists(Path.Combine(stagingPath, InitializationIntentV4Name)) &&
            File.Exists(Path.Combine(stagingPath, InitializationIntentTempV4Name)))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
    }

    private void WriteInitializationIntentV4(
        string rootPath,
        ConsumedGrantInitializationBindingV4 binding,
        byte[] manifestBytes)
    {
        ValidateInitializationBindingV4(binding);
        string path = Path.Combine(rootPath, InitializationIntentV4Name);
        string tempPath = Path.Combine(rootPath, InitializationIntentTempV4Name);
        if (File.Exists(path) || Directory.Exists(path) ||
            File.Exists(tempPath) || Directory.Exists(tempPath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        string manifestSha256 = StrictJson.Sha256Hex(manifestBytes);
        byte[]? payload = null;
        byte[]? plaintext = null;
        byte[]? protectedValue = null;
        try
        {
            payload = StrictJson.Canonicalize(
                InitializationIntentV4Element(binding, manifestSha256, intentSha256: null));
            string intentSha256 = StrictJson.Sha256Hex(payload);
            plaintext = StrictJson.Canonicalize(
                InitializationIntentV4Element(binding, manifestSha256, intentSha256));
            if (plaintext.Length <= 0 ||
                plaintext.Length > InitializationIntentV4MaximumBytes)
            {
                throw new ReceiptException(Reason.StorageFailure);
            }
            protectedValue = CurrentUserDpapi.Protect(plaintext);
            if (protectedValue.Length <= 0 ||
                protectedValue.Length > InitializationIntentV4MaximumBytes)
            {
                throw new ReceiptException(Reason.StorageFailure);
            }
            if (InitializationIntentCrashPointV4 ==
                InitializationIntentCrashPointV4.BeforeTempCreate)
            {
                InitializationIntentCrashPointV4 =
                    InitializationIntentCrashPointV4.None;
                throw new ReceiptException(Reason.StorageFailure);
            }
            using (FileStream stream = new(
                       tempPath,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       bufferSize: 4096,
                       FileOptions.WriteThrough))
            {
                ProtectedAcl.ProtectFile(tempPath);
                stream.Write(protectedValue);
                stream.Flush(flushToDisk: true);
            }
            if (InitializationIntentCrashPointV4 ==
                InitializationIntentCrashPointV4.AfterTempFlush)
            {
                InitializationIntentCrashPointV4 =
                    InitializationIntentCrashPointV4.None;
                throw new ReceiptException(
                    Reason.StorageFailure,
                    receiptStoreMutated: true);
            }
            AtomicFile.MoveNoReplaceWriteThrough(tempPath, path);
            PathGuard.RequireNoReparse(path);
            ProtectedAcl.VerifyFile(path);
            if (InitializationIntentCrashPointV4 ==
                InitializationIntentCrashPointV4.AfterAtomicRename)
            {
                InitializationIntentCrashPointV4 =
                    InitializationIntentCrashPointV4.None;
                throw new ReceiptException(
                    Reason.StorageFailure,
                    receiptStoreMutated: true);
            }
        }
        catch (ReceiptException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException)
        {
            throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
        }
        finally
        {
            if (payload is not null)
            {
                CryptographicOperations.ZeroMemory(payload);
            }
            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
            if (protectedValue is not null)
            {
                CryptographicOperations.ZeroMemory(protectedValue);
            }
        }
    }

    private void WriteInitializationManifestV4(string path, byte[] bytes)
    {
        try
        {
            using (FileStream stream = new(
                       path,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       bufferSize: 4096,
                       FileOptions.WriteThrough))
            {
                if (InitializationIntentCrashPointV4 ==
                    InitializationIntentCrashPointV4.AfterManifestCreate)
                {
                    InitializationIntentCrashPointV4 =
                        InitializationIntentCrashPointV4.None;
                    throw new ReceiptException(
                        Reason.StorageFailure,
                        receiptStoreMutated: true);
                }
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
                if (InitializationIntentCrashPointV4 ==
                    InitializationIntentCrashPointV4.AfterManifestFlush)
                {
                    InitializationIntentCrashPointV4 =
                        InitializationIntentCrashPointV4.None;
                    throw new ReceiptException(
                        Reason.StorageFailure,
                        receiptStoreMutated: true);
                }
            }
            ProtectedAcl.ProtectFile(path);
        }
        catch (ReceiptException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException)
        {
            throw new ReceiptException(
                Reason.StorageFailure,
                receiptStoreMutated: true);
        }
    }

    private static InitializationIntentV4 ReadInitializationIntentV4(
        string containerPath)
    {
        string path = Path.Combine(containerPath, InitializationIntentV4Name);
        if (!File.Exists(path) || Directory.Exists(path))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        PathGuard.RequireNoReparse(path);
        ProtectedAcl.VerifyFile(path);

        byte[] protectedValue = ReadBounded(path, InitializationIntentV4MaximumBytes);
        byte[]? plaintext = null;
        byte[]? canonical = null;
        byte[]? payload = null;
        try
        {
            plaintext = CurrentUserDpapi.Unprotect(protectedValue);
            if (plaintext.Length <= 0 || plaintext.Length > InitializationIntentV4MaximumBytes)
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }
            using JsonDocument document = StrictJson.Parse(plaintext);
            canonical = StrictJson.Canonicalize(document.RootElement);
            if (!plaintext.AsSpan().SequenceEqual(canonical))
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }

            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                document.RootElement,
                "schema", "trustRootId", "verificationKeyIdSha256",
                "trustRevision", "trustDocumentSha256", "grantId", "runId",
                "targetScopeSha256", "grantBindingSha256", "claimSha256",
                "sourceCommit", "sourceTree", "observerSourceCommit",
                "observerSourceTree", "pinSetSha256",
                "preapprovalEvidenceSha256", "proofOperationsSha256",
                "manifestSha256", "intentSha256");
            if (StrictJson.RequireString(value["schema"], 64) !=
                InitializationIntentV4Schema)
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }

            ConsumedGrantInitializationBindingV4 binding = new(
                StrictJson.RequireString(value["grantId"], 36),
                StrictJson.RequireString(value["runId"], 36),
                ManifestInput.RequireSha256(value["targetScopeSha256"]),
                ManifestInput.RequireSha256(value["grantBindingSha256"]),
                ManifestInput.RequireSha256(value["claimSha256"]),
                StrictJson.RequireString(value["trustRootId"], 36),
                ManifestInput.RequireSha256(value["verificationKeyIdSha256"]),
                StrictJson.RequireInteger(value["trustRevision"], 1, int.MaxValue),
                ManifestInput.RequireSha256(value["trustDocumentSha256"]),
                StrictJson.RequireString(value["sourceCommit"], 40),
                StrictJson.RequireString(value["sourceTree"], 40),
                StrictJson.RequireString(value["observerSourceCommit"], 40),
                StrictJson.RequireString(value["observerSourceTree"], 40),
                ManifestInput.RequireSha256(value["pinSetSha256"]),
                ManifestInput.RequireSha256(value["preapprovalEvidenceSha256"]),
                ManifestInput.RequireSha256(value["proofOperationsSha256"]));
            ValidateInitializationBindingV4(binding);
            string manifestSha256 = ManifestInput.RequireSha256(value["manifestSha256"]);
            string intentSha256 = ManifestInput.RequireSha256(value["intentSha256"]);
            payload = StrictJson.Canonicalize(
                InitializationIntentV4Element(binding, manifestSha256, intentSha256: null));
            if (!FixedTextEquals(StrictJson.Sha256Hex(payload), intentSha256))
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }
            return new InitializationIntentV4(binding, manifestSha256);
        }
        catch (ReceiptException exception) when (exception.Reason == Reason.InvalidRequest)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedValue);
            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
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

    private static void RequireInitializationIntentV4(
        string containerPath,
        ConsumedGrantInitializationBindingV4 expectedBinding,
        byte[] expectedManifestBytes)
    {
        InitializationIntentV4 intent = ReadInitializationIntentV4(containerPath);
        if (!SameInitializationBindingV4(intent.Binding, expectedBinding) ||
            !FixedTextEquals(
                intent.ManifestSha256,
                StrictJson.Sha256Hex(expectedManifestBytes)))
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
    }

    private static JsonElement InitializationIntentV4Element(
        ConsumedGrantInitializationBindingV4 binding,
        string manifestSha256,
        string? intentSha256)
    {
        Dictionary<string, object?> value = new(StringComparer.Ordinal)
        {
            ["schema"] = InitializationIntentV4Schema,
            ["trustRootId"] = binding.TrustRootId,
            ["verificationKeyIdSha256"] = binding.VerificationKeyIdSha256,
            ["trustRevision"] = binding.TrustRevision,
            ["trustDocumentSha256"] = binding.TrustDocumentSha256,
            ["grantId"] = binding.GrantId,
            ["runId"] = binding.RunId,
            ["targetScopeSha256"] = binding.TargetScopeSha256,
            ["grantBindingSha256"] = binding.GrantBindingSha256,
            ["claimSha256"] = binding.ClaimSha256,
            ["sourceCommit"] = binding.SourceCommit,
            ["sourceTree"] = binding.SourceTree,
            ["observerSourceCommit"] = binding.ObserverSourceCommit,
            ["observerSourceTree"] = binding.ObserverSourceTree,
            ["pinSetSha256"] = binding.PinSetSha256,
            ["preapprovalEvidenceSha256"] = binding.PreapprovalEvidenceSha256,
            ["proofOperationsSha256"] = binding.ProofOperationsSha256,
            ["manifestSha256"] = manifestSha256,
        };
        if (intentSha256 is not null)
        {
            value["intentSha256"] = intentSha256;
        }
        return StrictJson.ToElement(value);
    }

    private static void ValidateInitializationBindingV4(
        ConsumedGrantInitializationBindingV4 binding)
    {
        if (!ContractPatterns.IsUuidV4(binding.GrantId) ||
            !ContractPatterns.IsUuidV4(binding.RunId) ||
            !ContractPatterns.IsUuidV4(binding.TrustRootId) ||
            binding.TrustRevision < 1 ||
            !ContractPatterns.IsSha256(binding.VerificationKeyIdSha256) ||
            !ContractPatterns.IsSha256(binding.TrustDocumentSha256) ||
            !ContractPatterns.IsSha256(binding.TargetScopeSha256) ||
            !ContractPatterns.IsSha256(binding.GrantBindingSha256) ||
            !ContractPatterns.IsSha256(binding.ClaimSha256) ||
            !ContractPatterns.IsGitObject(binding.SourceCommit) ||
            !ContractPatterns.IsGitObject(binding.SourceTree) ||
            !ContractPatterns.IsGitObject(binding.ObserverSourceCommit) ||
            !ContractPatterns.IsGitObject(binding.ObserverSourceTree) ||
            !ContractPatterns.IsSha256(binding.PinSetSha256) ||
            !ContractPatterns.IsSha256(binding.PreapprovalEvidenceSha256) ||
            !ContractPatterns.IsSha256(binding.ProofOperationsSha256))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
    }

    private static bool SameInitializationBindingV4(
        ConsumedGrantInitializationBindingV4 left,
        ConsumedGrantInitializationBindingV4 right) =>
        left.TrustRevision == right.TrustRevision &&
        FixedTextEquals(left.GrantId, right.GrantId) &&
        FixedTextEquals(left.RunId, right.RunId) &&
        FixedTextEquals(left.TargetScopeSha256, right.TargetScopeSha256) &&
        FixedTextEquals(left.GrantBindingSha256, right.GrantBindingSha256) &&
        FixedTextEquals(left.ClaimSha256, right.ClaimSha256) &&
        FixedTextEquals(left.TrustRootId, right.TrustRootId) &&
        FixedTextEquals(left.VerificationKeyIdSha256, right.VerificationKeyIdSha256) &&
        FixedTextEquals(left.TrustDocumentSha256, right.TrustDocumentSha256) &&
        FixedTextEquals(left.SourceCommit, right.SourceCommit) &&
        FixedTextEquals(left.SourceTree, right.SourceTree) &&
        FixedTextEquals(left.ObserverSourceCommit, right.ObserverSourceCommit) &&
        FixedTextEquals(left.ObserverSourceTree, right.ObserverSourceTree) &&
        FixedTextEquals(left.PinSetSha256, right.PinSetSha256) &&
        FixedTextEquals(left.PreapprovalEvidenceSha256, right.PreapprovalEvidenceSha256) &&
        FixedTextEquals(left.ProofOperationsSha256, right.ProofOperationsSha256);

    private static bool FixedTextEquals(string left, string right)
    {
        byte[] leftBytes = Encoding.UTF8.GetBytes(left);
        byte[] rightBytes = Encoding.UTF8.GetBytes(right);
        try
        {
            return leftBytes.Length == rightBytes.Length &&
                CryptographicOperations.FixedTimeEquals(leftBytes, rightBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(leftBytes);
            CryptographicOperations.ZeroMemory(rightBytes);
        }
    }

    private static JsonElement CleanupIntentElement(CleanupIntent intent) =>
        StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = CleanupIntentSchema,
            ["runId"] = intent.RunId,
            ["rootBindingSha256"] = intent.RootBindingSha256,
            ["finalEvidence"] = FinalEvidenceCodec.ToJsonElement(intent.FinalEvidence),
        });

    private void DeleteCleanupTombstone(string tombstonePath, CleanupIntent intent)
    {
        ValidateCleanupRootEntries(tombstonePath, intent.RunId, allowMissingRun: true);
        string runPath = Path.Combine(tombstonePath, intent.RunId);
        if (Directory.Exists(runPath))
        {
            DeleteCleanupRun(runPath);
        }
        else if (File.Exists(runPath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        if (CleanupCrashPoint == SealedCleanupCrashPoint.AfterJournalDeletion)
        {
            CleanupCrashPoint = SealedCleanupCrashPoint.None;
            throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
        }

        DeleteFixedProtectedFile(Path.Combine(tombstonePath, RootLockName));
        DeleteFixedProtectedFile(Path.Combine(tombstonePath, CleanupIntentName));
        if (Directory.GetFileSystemEntries(tombstonePath).Length != 0)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        Directory.Delete(tombstonePath, recursive: false);
        if (Directory.Exists(tombstonePath) || File.Exists(tombstonePath))
        {
            throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
        }
    }

    private static void DeleteIncompleteInitializationTombstone(string tombstonePath)
    {
        PathGuard.RequireNoReparseComponents(tombstonePath);
        ProtectedAcl.VerifyDirectory(tombstonePath);
        string[] rootEntries = Directory.GetFileSystemEntries(tombstonePath);
        string[] runPaths = rootEntries
            .Where(Directory.Exists)
            .Where(entry => ContractPatterns.IsUuidV4(Path.GetFileName(entry)))
            .ToArray();
        if (runPaths.Length > 1)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        string? runPath = runPaths.SingleOrDefault();
        if (rootEntries.Any(entry =>
                !(File.Exists(entry) && Path.GetFileName(entry) == RootLockName) &&
                !StringComparer.OrdinalIgnoreCase.Equals(entry, runPath)))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        if (runPath is not null)
        {
            ValidateIncompleteInitializationLayout(
                runPath,
                expectedManifestBytes: null,
                requireRecoverableDigestKey: false,
                rejectAuthenticatedRecord: true,
                allowCleanupProgress: true);
            DeleteIncompleteInitializationRun(runPath);
        }

        string rootLock = Path.Combine(tombstonePath, RootLockName);
        if (File.Exists(rootLock))
        {
            DeleteFixedProtectedFile(rootLock);
        }
        else if (Directory.Exists(rootLock))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        if (Directory.GetFileSystemEntries(tombstonePath).Length != 0)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        Directory.Delete(tombstonePath, recursive: false);
    }

    private void DeleteIncompleteInitializationTombstoneV4(
        string tombstonePath,
        string expectedRunId)
    {
        ValidateInitializationContainerV4(tombstonePath, allowCleanupProgress: true);
        RequireOnlyExpectedInitializationRunV4(
            tombstonePath,
            expectedRunId,
            allowMissingRun: true);
        string runPath = Path.Combine(tombstonePath, expectedRunId);
        if (Directory.Exists(runPath))
        {
            ValidateIncompleteInitializationLayoutV4ForCleanup(runPath);
            DeleteIncompleteInitializationRun(runPath);
            if (IncompleteInitializationCleanupCrashPoint ==
                IncompleteInitializationCleanupCrashPoint.AfterRunDeletion)
            {
                IncompleteInitializationCleanupCrashPoint =
                    IncompleteInitializationCleanupCrashPoint.None;
                throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
            }
        }
        else if (File.Exists(runPath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        string rootLock = Path.Combine(tombstonePath, RootLockName);
        if (File.Exists(rootLock))
        {
            DeleteFixedProtectedFile(rootLock);
        }
        else if (Directory.Exists(rootLock))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        string intent = Path.Combine(tombstonePath, InitializationIntentV4Name);
        if (File.Exists(intent))
        {
            DeleteFixedProtectedFile(intent);
        }
        else if (Directory.Exists(intent))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        if (IncompleteInitializationCleanupCrashPoint ==
            IncompleteInitializationCleanupCrashPoint.AfterIntentDeletion)
        {
            IncompleteInitializationCleanupCrashPoint =
                IncompleteInitializationCleanupCrashPoint.None;
            throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
        }
        if (Directory.GetFileSystemEntries(tombstonePath).Length != 0)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        Directory.Delete(tombstonePath, recursive: false);
    }

    private static void DeleteIncompleteInitializationRun(string runPath)
    {
        string assetsPath = Path.Combine(runPath, AssetsName);
        if (Directory.Exists(assetsPath))
        {
            foreach (string entry in Directory.GetFileSystemEntries(assetsPath))
            {
                DeleteFixedProtectedFile(entry);
            }
            Directory.Delete(assetsPath, recursive: false);
        }
        else if (File.Exists(assetsPath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        string recordsPath = Path.Combine(runPath, RecordsName);
        if (Directory.Exists(recordsPath))
        {
            foreach (string entry in Directory.GetFileSystemEntries(recordsPath))
            {
                DeleteFixedProtectedFile(entry);
            }
            Directory.Delete(recordsPath, recursive: false);
        }
        else if (File.Exists(recordsPath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        foreach (string name in new[] { RunMarkerName, KeyName, ManifestName, RunLockName })
        {
            string path = Path.Combine(runPath, name);
            if (File.Exists(path))
            {
                DeleteFixedProtectedFile(path);
            }
            else if (Directory.Exists(path))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
        }

        if (Directory.GetFileSystemEntries(runPath).Length != 0)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        Directory.Delete(runPath, recursive: false);
    }

    private static void DeleteCleanupRun(string runPath)
    {
        PathGuard.RequireNoReparseComponents(runPath);
        ProtectedAcl.VerifyDirectory(runPath);
        string[] allowed = [RunLockName, RunMarkerName, ManifestName, KeyName, RecordsName, AssetsName];
        string[] entries = Directory.GetFileSystemEntries(runPath);
        if (entries.Any(entry => !allowed.Contains(Path.GetFileName(entry), StringComparer.Ordinal)))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        string assetsPath = Path.Combine(runPath, AssetsName);
        if (Directory.Exists(assetsPath))
        {
            DeleteCleanupAssets(assetsPath);
        }
        else if (File.Exists(assetsPath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        string recordsPath = Path.Combine(runPath, RecordsName);
        if (Directory.Exists(recordsPath))
        {
            DeleteCleanupRecords(recordsPath);
        }
        else if (File.Exists(recordsPath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        foreach (string name in new[] { KeyName, RunMarkerName, ManifestName, RunLockName })
        {
            string path = Path.Combine(runPath, name);
            if (File.Exists(path))
            {
                DeleteFixedProtectedFile(path);
            }
            else if (Directory.Exists(path))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
        }
        if (Directory.GetFileSystemEntries(runPath).Length != 0)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        Directory.Delete(runPath, recursive: false);
    }

    private static void DeleteCleanupAssets(string assetsPath)
    {
        PathGuard.RequireNoReparse(assetsPath);
        ProtectedAcl.VerifyDirectory(assetsPath);
        foreach (string entry in Directory.GetFileSystemEntries(assetsPath))
        {
            string name = Path.GetFileName(entry);
            if ((name is DigestKeyAssetName or DigestKeyStagingName or SelectorAssetName) &&
                File.Exists(entry))
            {
                DeleteFixedProtectedFile(entry);
                continue;
            }
            if ((name is PackageAssetName or PackageStagingName or PackageDeleteTombstoneName) &&
                Directory.Exists(entry))
            {
                DeletePackageDirectoryAllowPartial(entry);
                continue;
            }
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        Directory.Delete(assetsPath, recursive: false);
    }

    private static void DeletePackageDirectoryAllowPartial(string path)
    {
        ValidatePackageDirectoryEntries(
            path,
            allowPartial: true,
            allowEmptyFiles: true);
        foreach (string entry in Directory.GetFileSystemEntries(path))
        {
            DeleteFixedProtectedFile(entry);
        }
        Directory.Delete(path, recursive: false);
    }

    private static void DeleteCleanupRecords(string recordsPath)
    {
        PathGuard.RequireNoReparse(recordsPath);
        ProtectedAcl.VerifyDirectory(recordsPath);
        foreach (string entry in Directory.GetFileSystemEntries(recordsPath))
        {
            string name = Path.GetFileName(entry);
            if (!File.Exists(entry) || name.Length != 15 ||
                !name.EndsWith(".json", StringComparison.Ordinal) ||
                !name[..10].All(char.IsAsciiDigit))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            DeleteFixedProtectedFile(entry);
        }
        Directory.Delete(recordsPath, recursive: false);
    }

    private static void DeleteFixedProtectedFile(string path)
    {
        if (!File.Exists(path) || Directory.Exists(path))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        PathGuard.RequireNoReparse(path);
        ProtectedAcl.VerifyFile(path);
        File.Delete(path);
        if (File.Exists(path) || Directory.Exists(path))
        {
            throw new ReceiptException(Reason.StorageFailure);
        }
    }

    private static void ValidateCleanupRootEntries(
        string rootPath,
        string runId,
        bool allowMissingRun)
    {
        string[] entries = Directory.GetFileSystemEntries(rootPath);
        foreach (string entry in entries)
        {
            string name = Path.GetFileName(entry);
            PathGuard.RequireNoReparse(entry);
            if ((name is RootLockName or CleanupIntentName) && File.Exists(entry))
            {
                ProtectedAcl.VerifyFile(entry);
                long maximumBytes = name == CleanupIntentName
                    ? CleanupIntentMaximumBytes
                    : EndpointSelectorMaximumBytes;
                FileInfo info = new(entry);
                if ((name == CleanupIntentName && info.Length <= 0) ||
                    info.Length > maximumBytes)
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }
                continue;
            }
            if (name == runId && Directory.Exists(entry))
            {
                ProtectedAcl.VerifyDirectory(entry);
                continue;
            }
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        if (!File.Exists(Path.Combine(rootPath, RootLockName)) ||
            !File.Exists(Path.Combine(rootPath, CleanupIntentName)) ||
            (!allowMissingRun && !Directory.Exists(Path.Combine(rootPath, runId))))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
    }

    private static bool RunLayoutNamesAreComplete(string runPath)
    {
        string[] expected = [RunLockName, RunMarkerName, ManifestName, KeyName, RecordsName, AssetsName];
        try
        {
            return Directory.GetFileSystemEntries(runPath)
                .Select(Path.GetFileName)
                .Order(StringComparer.Ordinal)
                .SequenceEqual(expected.Order(StringComparer.Ordinal), StringComparer.Ordinal);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
    }

    private static void RequireSameFinalEvidence(
        PrivacySafeFinalEvidence? first,
        PrivacySafeFinalEvidence second)
    {
        if (first is not null && first != second)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
    }

    private string RootCleanupTombstonePath() =>
        Path.GetFullPath(_root + RootCleanupTombstoneSuffix);

    private string IncompleteInitializationTombstonePath() =>
        Path.GetFullPath(_root + IncompleteInitializationTombstoneSuffix);

    private string IncompleteInitializationTombstonePathV4(string grantId)
    {
        if (!ContractPatterns.IsUuidV4(grantId))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        return Path.GetFullPath(
            _root + IncompleteInitializationTombstoneSuffixV4 + "-" + grantId);
    }

    private string InitializationStagingPathV4(string grantId)
    {
        if (!ContractPatterns.IsUuidV4(grantId))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        return Path.GetFullPath(_root + InitializationStagingSuffixV4 + grantId);
    }

    private string DiscoverActiveRunIdLocked()
    {
        string[] entries;
        try
        {
            entries = Directory.GetFileSystemEntries(_root);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        if (entries.Length == 1 &&
            Path.GetFileName(entries[0]) == RootLockName &&
            File.Exists(entries[0]))
        {
            throw new ReceiptException(Reason.RunNotFound);
        }

        if (entries.Length != 2)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        string? runId = null;
        foreach (string entry in entries)
        {
            PathGuard.RequireNoReparse(entry);
            string name = Path.GetFileName(entry);
            if (name == RootLockName && File.Exists(entry))
            {
                continue;
            }

            if (runId is not null || !Directory.Exists(entry) || !ContractPatterns.IsUuidV4(name))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }

            runId = name;
        }

        return runId ?? throw new ReceiptException(Reason.RunNotFound);
    }

    private void WriteAtomicAsset(string runPath, string assetName, byte[] bytes)
    {
        string assetsPath = Path.Combine(runPath, AssetsName);
        PathGuard.RequireNoReparse(assetsPath);
        ProtectedAcl.VerifyDirectory(assetsPath);
        string finalPath = Path.Combine(assetsPath, assetName);
        string tempPath = finalPath + ".tmp";
        if (File.Exists(finalPath) || Directory.Exists(finalPath) ||
            File.Exists(tempPath) || Directory.Exists(tempPath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        if (AssetCrashPoint == AtomicAssetCrashPoint.BeforeTempCreate)
        {
            AssetCrashPoint = AtomicAssetCrashPoint.None;
            throw new ReceiptException(Reason.StorageFailure);
        }

        try
        {
            WriteTemp(tempPath, bytes);
            if (AssetCrashPoint == AtomicAssetCrashPoint.AfterTempFlush)
            {
                AssetCrashPoint = AtomicAssetCrashPoint.None;
                throw new ReceiptException(Reason.StorageFailure);
            }

            AtomicFile.MoveNoReplaceWriteThrough(tempPath, finalPath);
            PathGuard.RequireNoReparse(finalPath);
            ProtectedAcl.VerifyFile(finalPath);
            if (AssetCrashPoint == AtomicAssetCrashPoint.AfterAtomicRename)
            {
                AssetCrashPoint = AtomicAssetCrashPoint.None;
                throw new ReceiptException(Reason.StorageFailure);
            }
        }
        catch (ReceiptException)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new ReceiptException(Reason.StorageFailure);
        }
    }

    private void CreateDigestKeyAssetLocked(string runPath, ReadOnlySpan<byte> plaintextKey)
    {
        byte[] copy = plaintextKey.ToArray();
        byte[]? protectedValue = null;
        try
        {
            if (copy.Length != DigestKeyPlaintextBytes)
            {
                throw new ReceiptException(Reason.InvalidRequest);
            }

            protectedValue = CurrentUserDpapi.Protect(copy);
            WriteAtomicAsset(runPath, DigestKeyAssetName, protectedValue);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
            if (protectedValue is not null)
            {
                CryptographicOperations.ZeroMemory(protectedValue);
            }
        }
    }

    private byte[] RecoverDigestKeyAssetLocked(string runPath)
    {
        string assetsPath = Path.Combine(runPath, AssetsName);
        string finalPath = Path.Combine(assetsPath, DigestKeyAssetName);
        string stagingPath = Path.Combine(assetsPath, DigestKeyStagingName);
        bool finalPresent = File.Exists(finalPath) && !Directory.Exists(finalPath);
        bool stagingPresent = File.Exists(stagingPath) && !Directory.Exists(stagingPath);
        if (finalPresent == stagingPresent)
        {
            throw new ReceiptException(Reason.StorageFailure);
        }

        string source = stagingPresent ? stagingPath : finalPath;
        PathGuard.RequireNoReparse(source);
        ProtectedAcl.VerifyFile(source);
        byte[] protectedValue = ReadBounded(source, ProtectedAssetMaximumBytes);
        byte[]? plaintext = null;
        try
        {
            plaintext = CurrentUserDpapi.Unprotect(protectedValue);
            if (plaintext.Length != DigestKeyPlaintextBytes)
            {
                throw new ReceiptException(Reason.DpapiFailure);
            }

            if (stagingPresent)
            {
                AtomicFile.MoveNoReplaceWriteThrough(stagingPath, finalPath);
                PathGuard.RequireNoReparse(finalPath);
                ProtectedAcl.VerifyFile(finalPath);
                if (AssetCrashPoint == AtomicAssetCrashPoint.AfterAtomicRename)
                {
                    AssetCrashPoint = AtomicAssetCrashPoint.None;
                    throw new ReceiptException(
                        Reason.StorageFailure,
                        receiptStoreMutated: true);
                }
            }

            return plaintext.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedValue);
            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    private void CompleteJournalInitializationLocked(
        string runPath,
        StoredManifest manifest,
        byte[] manifestBytes)
    {
        string keyPath = Path.Combine(runPath, KeyName);
        byte[]? key = null;
        byte[]? protectedKey = null;
        try
        {
            if (File.Exists(keyPath) && !Directory.Exists(keyPath))
            {
                PathGuard.RequireNoReparse(keyPath);
                ProtectedAcl.VerifyFile(keyPath);
                protectedKey = ReadBounded(keyPath, ProtectedAssetMaximumBytes);
                key = CurrentUserDpapi.Unprotect(protectedKey);
                if (key.Length != 32)
                {
                    throw new ReceiptException(Reason.DpapiFailure);
                }
            }
            else
            {
                if (Directory.Exists(keyPath))
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }

                key = RandomNumberGenerator.GetBytes(32);
                protectedKey = CurrentUserDpapi.Protect(key);
                WriteImmutable(keyPath, protectedKey);
            }

            string markerPath = Path.Combine(runPath, RunMarkerName);
            JsonElement marker = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["schema"] = ContractConstants.RunMarkerSchema,
                ["runId"] = manifest.RunId,
            });
            byte[] markerBytes = StrictJson.Canonicalize(marker);
            try
            {
                WriteOrVerifyImmutable(markerPath, markerBytes, 512);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(markerBytes);
            }

            string manifestSha256 = StrictJson.Sha256Hex(manifestBytes);
            string recordsPath = Path.Combine(runPath, RecordsName);
            string[] records = Directory.GetFileSystemEntries(recordsPath);
            if (records.Length == 0)
            {
                JsonElement initialPayload = StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["manifestSha256"] = manifestSha256,
                    ["approvedPinSetSha256"] = manifest.ApprovedPinSetSha256,
                    ["proofPlanSha256"] = manifest.ProofPlanSha256,
                    ["preflightEvidenceSha256"] = manifest.PreflightEvidenceSha256,
                    ["preflightEvidence"] = manifest.PreflightEvidence,
                    ["baselineSha256"] = manifest.BaselineSha256,
                    ["initialResidueSha256"] = manifest.InitialResidueSha256,
                });
                WriteRecord(
                    runPath,
                    key,
                    manifestSha256,
                    sequence: 0,
                    previousSha256: null,
                    "run-manifest",
                    initialPayload);
            }
            else if (records.Length != 1 ||
                     Path.GetFileName(records[0]) != RecordFileName(0) ||
                     !File.Exists(records[0]))
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }
        }
        finally
        {
            if (key is not null)
            {
                CryptographicOperations.ZeroMemory(key);
            }

            if (protectedKey is not null)
            {
                CryptographicOperations.ZeroMemory(protectedKey);
            }
        }
    }

    private static void WriteOrVerifyImmutable(string path, byte[] expected, int maximumBytes)
    {
        if (!File.Exists(path))
        {
            if (Directory.Exists(path))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }

            WriteImmutable(path, expected);
            return;
        }

        if (Directory.Exists(path))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        PathGuard.RequireNoReparse(path);
        ProtectedAcl.VerifyFile(path);
        byte[] existing = ReadBounded(path, maximumBytes);
        try
        {
            if (!existing.AsSpan().SequenceEqual(expected))
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(existing);
        }
    }

    private static byte[] ReadAsset(string runPath, string assetName, int maximumBytes)
    {
        string assetsPath = Path.Combine(runPath, AssetsName);
        PathGuard.RequireNoReparse(assetsPath);
        ProtectedAcl.VerifyDirectory(assetsPath);
        string path = Path.Combine(assetsPath, assetName);
        if (!File.Exists(path) || Directory.Exists(path))
        {
            throw new ReceiptException(Reason.StorageFailure);
        }

        PathGuard.RequireNoReparse(path);
        ProtectedAcl.VerifyFile(path);
        return ReadBounded(path, maximumBytes);
    }

    private void DeleteAsset(string runPath, string assetName)
    {
        string assetsPath = Path.Combine(runPath, AssetsName);
        PathGuard.RequireNoReparse(assetsPath);
        ProtectedAcl.VerifyDirectory(assetsPath);
        string path = Path.Combine(assetsPath, assetName);
        if (!File.Exists(path) || Directory.Exists(path))
        {
            throw new ReceiptException(Reason.StorageFailure);
        }

        PathGuard.RequireNoReparse(path);
        ProtectedAcl.VerifyFile(path);
        if (AssetCrashPoint == AtomicAssetCrashPoint.BeforeDelete)
        {
            AssetCrashPoint = AtomicAssetCrashPoint.None;
            throw new ReceiptException(Reason.StorageFailure);
        }

        try
        {
            File.Delete(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new ReceiptException(Reason.StorageFailure);
        }

        if (File.Exists(path) || Directory.Exists(path))
        {
            throw new ReceiptException(Reason.StorageFailure);
        }

        if (AssetCrashPoint == AtomicAssetCrashPoint.AfterDelete)
        {
            AssetCrashPoint = AtomicAssetCrashPoint.None;
            throw new ReceiptException(Reason.StorageFailure);
        }
    }

    private static EndpointSelectorAsset ParseEndpointSelector(byte[] bytes, string expectedRunId)
    {
        try
        {
            using JsonDocument document = StrictJson.Parse(bytes);
            byte[] canonical = StrictJson.Canonicalize(document.RootElement);
            try
            {
                if (!bytes.AsSpan().SequenceEqual(canonical))
                {
                    throw new ReceiptException(Reason.JournalInvalid);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(canonical);
            }

            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                document.RootElement,
                "schema",
                "runId",
                "deviceInstanceId",
                "publishedInf");
            if (StrictJson.RequireString(value["schema"], 64) != ContractConstants.EndpointSelectorSchema)
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }

            EndpointSelectorAsset selector = new(
                StrictJson.RequireString(value["runId"], 36),
                StrictJson.RequireString(value["deviceInstanceId"], 256),
                StrictJson.RequireString(value["publishedInf"], 32));
            return ValidateEndpointSelector(selector, expectedRunId, Reason.JournalInvalid);
        }
        catch (ReceiptException exception) when (exception.Reason == Reason.InvalidRequest)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
    }

    private static EndpointSelectorAsset ValidateEndpointSelector(
        EndpointSelectorAsset selector,
        string expectedRunId,
        Reason invalidReason = Reason.InvalidRequest)
    {
        string expectedDevice = "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
            expectedRunId.Replace("-", string.Empty, StringComparison.Ordinal).ToUpperInvariant();
        if (!ContractPatterns.IsUuidV4(selector.RunId) ||
            selector.RunId != expectedRunId ||
            selector.DeviceInstanceId != expectedDevice ||
            !ContractPatterns.IsPublishedInf(selector.PublishedInf))
        {
            throw new ReceiptException(invalidReason);
        }

        return selector;
    }

    private sealed class PackageFileCustody : IDisposable
    {
        private readonly string _infPath;
        private readonly string _sysPath;
        private readonly string _catPath;
        private FileStream? _inf;
        private FileStream? _sys;
        private FileStream? _cat;

        internal PackageFileCustody(string infPath, string sysPath, string catPath)
        {
            _infPath = infPath;
            _sysPath = sysPath;
            _catPath = catPath;
            try
            {
                _inf = OpenFixed(infPath);
                _sys = OpenFixed(sysPath);
                _cat = OpenFixed(catPath);
                InfSha256 = HashHeld(_inf);
                SysSha256 = HashHeld(_sys);
                CatSha256 = HashHeld(_cat);
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        internal string InfSha256 { get; } = string.Empty;

        internal string SysSha256 { get; } = string.Empty;

        internal string CatSha256 { get; } = string.Empty;

        internal bool ConfirmCurrent()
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

        internal ProtectedSignedPackageLease Transfer(
            FileStream rootLock,
            FileStream runLock,
            object authority,
            string runPath)
        {
            FileStream inf = _inf ?? throw new ObjectDisposedException(nameof(PackageFileCustody));
            FileStream sys = _sys ?? throw new ObjectDisposedException(nameof(PackageFileCustody));
            FileStream cat = _cat ?? throw new ObjectDisposedException(nameof(PackageFileCustody));
            ProtectedSignedPackageLease result = new(
                _infPath,
                _sysPath,
                _catPath,
                inf,
                sys,
                cat,
                rootLock,
                runLock,
                authority,
                runPath,
                InfSha256,
                SysSha256,
                CatSha256);
            _inf = null;
            _sys = null;
            _cat = null;
            return result;
        }

        public void Dispose()
        {
            _inf?.Dispose();
            _sys?.Dispose();
            _cat?.Dispose();
            _inf = null;
            _sys = null;
            _cat = null;
        }

        private static FileStream OpenFixed(string path)
        {
            PathGuard.RequireNoReparse(path);
            ProtectedAcl.VerifyFile(path);
            return new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: 4096,
                FileOptions.RandomAccess);
        }

        private static string HashHeld(FileStream stream)
        {
            long length = stream.Length;
            if (length <= 0 || length > SignedPackageFileMaximumBytes)
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            stream.Position = 0;
            byte[] digest = SHA256.HashData(stream);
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
                CryptographicOperations.ZeroMemory(digest);
                stream.Position = 0;
            }
        }
    }

    private sealed class DigestKeyEnvelopeCustody : IDisposable
    {
        private FileStream? _stream;

        internal DigestKeyEnvelopeCustody(string runPath)
        {
            string assetsPath = Path.Combine(runPath, AssetsName);
            PathGuard.RequireNoReparse(assetsPath);
            ProtectedAcl.VerifyDirectory(assetsPath);
            string path = Path.Combine(assetsPath, DigestKeyAssetName);
            PathGuard.RequireNoReparse(path);
            ProtectedAcl.VerifyFile(path);
            try
            {
                _stream = new FileStream(
                    path,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.Read,
                    bufferSize: 4096,
                    FileOptions.RandomAccess);
                Sha256 = ReadAndValidate(_stream);
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        internal string Sha256 { get; } = string.Empty;

        internal bool ConfirmCurrent()
        {
            try
            {
                return _stream is not null &&
                    string.Equals(ReadAndValidate(_stream), Sha256, StringComparison.Ordinal);
            }
            catch
            {
                return false;
            }
        }

        public void Dispose()
        {
            _stream?.Dispose();
            _stream = null;
        }

        private static string ReadAndValidate(FileStream stream)
        {
            long length = stream.Length;
            if (length <= 0 || length > ProtectedAssetMaximumBytes)
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }

            stream.Position = 0;
            byte[] protectedValue = new byte[checked((int)length)];
            byte[]? plaintext = null;
            try
            {
                stream.ReadExactly(protectedValue);
                if (stream.ReadByte() != -1 || stream.Length != length)
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }
                plaintext = CurrentUserDpapi.Unprotect(protectedValue);
                if (plaintext.Length != DigestKeyPlaintextBytes)
                {
                    throw new ReceiptException(Reason.DpapiFailure);
                }
                return StrictJson.Sha256Hex(protectedValue);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(protectedValue);
                if (plaintext is not null)
                {
                    CryptographicOperations.ZeroMemory(plaintext);
                }
                stream.Position = 0;
            }
        }
    }

    private static void ValidateSignedPackageLengths(
        int infLength,
        int sysLength,
        int catLength)
    {
        if (new[] { infLength, sysLength, catLength }
            .Any(length => length <= 0 || length > SignedPackageFileMaximumBytes))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
    }

    private static void ValidatePinnedPackageHashes(
        StoredManifest manifest,
        byte[] inf,
        byte[] sys,
        byte[] cat)
    {
        if (StrictJson.Sha256Hex(inf) != manifest.PackageSha256["inf"] ||
            StrictJson.Sha256Hex(sys) != manifest.PackageSha256["sys"] ||
            StrictJson.Sha256Hex(cat) != manifest.PackageSha256["cat"])
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
    }

    private static SignedPackageAsset InspectProtectedPackageCandidate(
        string stagingPath,
        byte[] canonicalInf)
    {
        byte[]? inf = null;
        byte[]? sys = null;
        byte[]? cat = null;
        try
        {
            ValidatePackageDirectoryEntries(stagingPath, allowPartial: false);
            inf = ReadBounded(
                Path.Combine(stagingPath, PackageAssetFileNames[0]),
                SignedPackageFileMaximumBytes);
            sys = ReadBounded(
                Path.Combine(stagingPath, PackageAssetFileNames[1]),
                SignedPackageFileMaximumBytes);
            cat = ReadBounded(
                Path.Combine(stagingPath, PackageAssetFileNames[2]),
                SignedPackageFileMaximumBytes);
            ValidatePackageDirectoryEntries(stagingPath, allowPartial: false);
            if (!inf.AsSpan().SequenceEqual(canonicalInf))
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }

            SignedPackageAsset result = new(inf, sys, cat);
            inf = null;
            sys = null;
            cat = null;
            return result;
        }
        catch (ReceiptException exception) when (exception.Reason != Reason.TransitionRejected)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        finally
        {
            if (inf is not null)
            {
                CryptographicOperations.ZeroMemory(inf);
            }
            if (sys is not null)
            {
                CryptographicOperations.ZeroMemory(sys);
            }
            if (cat is not null)
            {
                CryptographicOperations.ZeroMemory(cat);
            }
        }
    }

    private static PartialSignedPackageRealizationV2 ReadPartialPackageRealization(
        string packagePath,
        PartialSignedPackageStateV2 state)
    {
        string?[] hashes = new string?[PackageAssetFileNames.Length];
        bool[] present = PackageAssetFileNames
            .Select(name => File.Exists(Path.Combine(packagePath, name)))
            .ToArray();

        for (int index = 0; index < PackageAssetFileNames.Length; index++)
        {
            if (!present[index])
            {
                continue;
            }
            byte[] bytes = ReadBoundedAllowEmpty(
                Path.Combine(packagePath, PackageAssetFileNames[index]),
                SignedPackageFileMaximumBytes);
            try
            {
                hashes[index] = StrictJson.Sha256Hex(bytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
        ValidatePackageDirectoryEntries(
            packagePath,
            allowPartial: state != PartialSignedPackageStateV2.Present,
            allowEmptyFiles: true);

        return new PartialSignedPackageRealizationV2(
            state,
            hashes[0],
            hashes[1],
            hashes[2]);
    }

    private static void ValidateSignedPackageHashes(
        JournalState state,
        byte[] inf,
        byte[] sys,
        byte[] cat)
    {
        MutationSelectorFacts facts = state.ReadMutationSelectorFacts(
            "create-signed-assets");
        if (facts.PartialRealization ||
            facts.SignedInfSha256 is null ||
            facts.SignedSysSha256 is null ||
            facts.SignedCatSha256 is null)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        if (StrictJson.Sha256Hex(inf) != facts.SignedInfSha256 ||
            StrictJson.Sha256Hex(sys) != facts.SignedSysSha256 ||
            StrictJson.Sha256Hex(cat) != facts.SignedCatSha256)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
    }

    private static SignedPackageAsset ReadSignedPackageDirectory(
        string packagePath,
        JournalState state,
        Reason invalidReason)
    {
        byte[]? inf = null;
        byte[]? sys = null;
        byte[]? cat = null;
        try
        {
            ValidatePackageDirectoryEntries(packagePath, allowPartial: false);
            inf = ReadBounded(
                Path.Combine(packagePath, PackageAssetFileNames[0]),
                SignedPackageFileMaximumBytes);
            sys = ReadBounded(
                Path.Combine(packagePath, PackageAssetFileNames[1]),
                SignedPackageFileMaximumBytes);
            cat = ReadBounded(
                Path.Combine(packagePath, PackageAssetFileNames[2]),
                SignedPackageFileMaximumBytes);
            ValidateSignedPackageHashes(state, inf, sys, cat);
            SignedPackageAsset result = new(inf, sys, cat);
            inf = null;
            sys = null;
            cat = null;
            return result;
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(invalidReason);
        }
        finally
        {
            if (inf is not null)
            {
                CryptographicOperations.ZeroMemory(inf);
            }
            if (sys is not null)
            {
                CryptographicOperations.ZeroMemory(sys);
            }
            if (cat is not null)
            {
                CryptographicOperations.ZeroMemory(cat);
            }
        }
    }

    private static void ValidatePartialSignedPackageDirectory(
        string packagePath,
        MutationSelectorFacts facts,
        bool allowDeletedSubset,
        bool allowFullSelectorStagingSubset)
    {
        ValidatePackageDirectoryEntries(
            packagePath,
            allowPartial: true,
            allowEmptyFiles: facts.PartialRealization);
        string?[] expectedHashes =
        [
            facts.SignedInfSha256,
            facts.SignedSysSha256,
            facts.SignedCatSha256,
        ];
        HashSet<string> expectedNames = PackageAssetFileNames
            .Where((_, index) => expectedHashes[index] is not null)
            .ToHashSet(StringComparer.Ordinal);
        HashSet<string> actualNames = Directory.GetFileSystemEntries(packagePath)
            .Select(static entry => Path.GetFileName(entry)!)
            .ToHashSet(StringComparer.Ordinal);
        bool exactSet = actualNames.SetEquals(expectedNames);
        bool subset = actualNames.IsSubsetOf(expectedNames);
        if ((!allowDeletedSubset && !allowFullSelectorStagingSubset && !exactSet) ||
            ((allowDeletedSubset || allowFullSelectorStagingSubset) && !subset) ||
            (!facts.PartialRealization && expectedNames.Count != PackageAssetFileNames.Length) ||
            (facts.PartialRealization && facts.SignedAssetState == "absent" &&
             expectedNames.Count != 0))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        for (int index = 0; index < PackageAssetFileNames.Length; index++)
        {
            string path = Path.Combine(packagePath, PackageAssetFileNames[index]);
            if (!File.Exists(path))
            {
                continue;
            }
            byte[] bytes = facts.PartialRealization
                ? ReadBoundedAllowEmpty(path, SignedPackageFileMaximumBytes)
                : ReadBounded(path, SignedPackageFileMaximumBytes);
            try
            {
                if (expectedHashes[index] is null ||
                    StrictJson.Sha256Hex(bytes) != expectedHashes[index])
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
    }

    private static void ValidatePackageDirectoryEntries(
        string path,
        bool allowPartial,
        bool allowEmptyFiles = false)
    {
        if (!Directory.Exists(path) || File.Exists(path))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        PathGuard.RequireNoReparse(path);
        ProtectedAcl.VerifyDirectory(path);
        string[] entries = Directory.GetFileSystemEntries(path);
        if ((!allowPartial && entries.Length != PackageAssetFileNames.Length) ||
            (allowPartial && entries.Length > PackageAssetFileNames.Length) ||
            entries.Any(entry =>
                !File.Exists(entry) ||
                !PackageAssetFileNames.Contains(Path.GetFileName(entry), StringComparer.Ordinal)))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        foreach (string entry in entries)
        {
            PathGuard.RequireNoReparse(entry);
            ProtectedAcl.VerifyFile(entry);
            FileInfo info = new(entry);
            if ((!allowEmptyFiles && info.Length <= 0) ||
                info.Length > SignedPackageFileMaximumBytes)
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
        }
    }

    private static void ValidateOwnedPackageDirectoryForRollback(string path) =>
        ValidatePackageDirectoryEntries(
            path,
            allowPartial: true,
            allowEmptyFiles: true);

    private void DeleteResumablePackageDirectory(string path)
    {
        ValidateOwnedPackageDirectoryForRollback(path);
        bool deletedOne = false;
        foreach (string name in PackageAssetFileNames)
        {
            string file = Path.Combine(path, name);
            if (!File.Exists(file))
            {
                if (Directory.Exists(file))
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }
                continue;
            }
            File.Delete(file);
            if (File.Exists(file) || Directory.Exists(file))
            {
                throw new ReceiptException(Reason.StorageFailure);
            }
            if (!deletedOne && PackageCrashPoint == AtomicPackageCrashPoint.AfterFirstDelete)
            {
                PackageCrashPoint = AtomicPackageCrashPoint.None;
                throw new ReceiptException(Reason.StorageFailure, receiptStoreMutated: true);
            }
            deletedOne = true;
        }
        Directory.Delete(path, recursive: false);
        if (Directory.Exists(path) || File.Exists(path))
        {
            throw new ReceiptException(Reason.StorageFailure);
        }
    }

    private static void MatchEndpointSelectorToJournalWhenPresent(
        JournalState state,
        EndpointSelectorAsset selector)
    {
        if (!state.TryReadExactMutationSelector("install-driver-package", out JsonElement exact))
        {
            return;
        }

        Dictionary<string, JsonElement> outer = StrictJson.RequireObject(
            exact,
            "schema",
            "runId",
            "manifestSha256",
            "forwardId",
            "inverseId",
            "targetScopeSha256",
            "sourceAndPackageBindingSha256",
            "selectorType",
            "selectorData");
        Dictionary<string, JsonElement> data = StrictJson.RequireObject(
            outer["selectorData"],
            "deviceInstanceId",
            "publishedInf",
            "provider",
            "originalInf",
            "installedInfSha256");
        if (StrictJson.RequireString(data["deviceInstanceId"], 256) != selector.DeviceInstanceId ||
            StrictJson.RequireString(data["publishedInf"], 32) != selector.PublishedInf)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
    }

    private StoreOutcome MutateExisting(
        string runId,
        Action<string, byte[], JournalState, IReadOnlyList<VerifiedRecord>> action)
    {
        if (!Directory.Exists(_root))
        {
            throw new ReceiptException(Reason.RunNotFound);
        }

        ValidateExistingRoot();
        using FileStream rootLock = AcquireRootLock(create: false);
        ValidateRootEntries(runId);
        string runPath = RunPath(runId);
        if (!Directory.Exists(runPath))
        {
            throw new ReceiptException(Reason.RunNotFound);
        }

        ValidateRunLockPreOpen(runPath);
        using FileStream runLock = AcquireRunLock(runPath);
        (JournalState state, List<VerifiedRecord> records, byte[] key) = LoadLockedWithKey(runPath);
        try
        {
            action(runPath, key, state, records);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        JournalState reloaded = LoadLocked(runPath);
        return new StoreOutcome(reloaded, Mutated: true);
    }

    private string StoredManifestRunIdForSelfTest()
    {
        string[] entries = Directory.Exists(_root)
            ? Directory.GetDirectories(_root)
            : [];
        if (entries.Length != 1)
        {
            throw new ReceiptException(Reason.RunNotFound);
        }

        string runId = Path.GetFileName(entries[0]);
        if (!ContractPatterns.IsUuidV4(runId))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        return runId;
    }

    private JournalState LoadLocked(string runPath)
    {
        (JournalState state, _, byte[] key) = LoadLockedWithKey(runPath);
        CryptographicOperations.ZeroMemory(key);
        return state;
    }

    private (JournalState State, List<VerifiedRecord> Records, byte[] Key) LoadLockedWithKey(string runPath)
    {
        ValidateRunLayout(runPath);
        byte[] markerBytes = ReadBounded(Path.Combine(runPath, RunMarkerName), 512);
        byte[] manifestBytes = ReadBounded(
            Path.Combine(runPath, ManifestName),
            ContractConstants.InitializeMaximumBytes);
        byte[] protectedKey = ReadBounded(Path.Combine(runPath, KeyName), 16 * 1024);
        byte[]? key = null;
        try
        {
            string runId = ParseMarker(markerBytes);
            StoredManifest manifest = StoredCodecs.ParseManifest(manifestBytes);
            string expectedRunId = Path.GetFileName(runPath);
            if (!ContractPatterns.IsUuidV4(expectedRunId) ||
                runId != expectedRunId ||
                manifest.RunId != expectedRunId ||
                manifest.OwnerSidSha256 != ProtectedAcl.CurrentOwnerSidSha256())
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }

            key = CurrentUserDpapi.Unprotect(protectedKey);
            if (key.Length != 32)
            {
                CryptographicOperations.ZeroMemory(key);
                key = null;
                throw new ReceiptException(Reason.DpapiFailure);
            }

            string manifestSha256 = StrictJson.Sha256Hex(manifestBytes);
            JournalState state = new(manifest, manifestSha256);
            List<VerifiedRecord> records = LoadRecords(runPath, key, state);
            return (state, records, key);
        }
        catch
        {
            if (key is not null)
            {
                CryptographicOperations.ZeroMemory(key);
            }

            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(markerBytes);
            CryptographicOperations.ZeroMemory(manifestBytes);
            CryptographicOperations.ZeroMemory(protectedKey);
        }
    }

    private static List<VerifiedRecord> LoadRecords(string runPath, byte[] key, JournalState state)
    {
        string recordsPath = Path.Combine(runPath, RecordsName);
        string[] entries = Directory.GetFileSystemEntries(recordsPath);
        if (entries.Length == 0 ||
            entries.Length > ContractConstants.JournalRecordMaximumCount ||
            entries.Any(Directory.Exists))
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        Array.Sort(entries, StringComparer.Ordinal);
        List<VerifiedRecord> records = [];
        string? previousSha256 = null;
        for (int sequence = 0; sequence < entries.Length; sequence++)
        {
            string expectedName = RecordFileName(sequence);
            if (Path.GetFileName(entries[sequence]) != expectedName)
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }

            PathGuard.RequireNoReparse(entries[sequence]);
            ProtectedAcl.VerifyFile(entries[sequence]);
            byte[] bytes = ReadBounded(entries[sequence], ContractConstants.RecordMaximumBytes);
            try
            {
                StoredRecord record = StoredCodecs.ParseRecord(bytes);
                byte[] payloadCanonical = StrictJson.Canonicalize(record.Payload);
                byte[] actualHmac = Convert.FromHexString(record.HmacSha256);
                byte[] expectedHmac = Convert.FromHexString(ComputeRecordHmac(key, record));
                bool valid;
                try
                {
                    valid = record.Sequence == sequence &&
                            record.ManifestSha256 == state.ManifestSha256 &&
                            record.PreviousRecordSha256 == previousSha256 &&
                            record.PayloadSha256 == StrictJson.Sha256Hex(payloadCanonical) &&
                            CryptographicOperations.FixedTimeEquals(actualHmac, expectedHmac);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(payloadCanonical);
                    CryptographicOperations.ZeroMemory(actualHmac);
                    CryptographicOperations.ZeroMemory(expectedHmac);
                }

                if (!valid)
                {
                    throw new ReceiptException(Reason.JournalInvalid);
                }

                string fullSha256 = StrictJson.Sha256Hex(bytes);
                records.Add(new VerifiedRecord(record, fullSha256));
                previousSha256 = fullSha256;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        ReplayRecords(records, state);
        return records;
    }

    private static void ReplayRecords(IReadOnlyList<VerifiedRecord> records, JournalState state)
    {
        if (records.Count == 0 || records[0].Record.Kind != "run-manifest")
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        ApplyJournalTransition(state.ApplyInitial, records[0].Record.Payload);
        int index = 1;
        while (index < records.Count)
        {
            VerifiedRecord current = records[index];
            if (current.Record.Kind == "run-manifest" || current.Record.Kind == AppendCommitKind)
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }

            if (current.Record.Kind == AppendIntentKind)
            {
                AppendIntent intent = ParseAppendIntent(current.Record.Payload);
                if (index + 1 < records.Count && records[index + 1].Record.Kind == AppendIntentKind)
                {
                    throw new ReceiptException(Reason.JournalInvalid);
                }

                if (index + 1 < records.Count && records[index + 1].Record.Kind == AppendCommitKind)
                {
                    JsonElement requestPayload = ParseAndMatchAppendCommit(
                        records[index + 1],
                        current.FullSha256,
                        intent);
                    ApplyJournalTransition(
                        payload => state.Apply(intent.RequestKind, payload),
                        requestPayload);
                    index += 2;
                    continue;
                }

                if (intent.RecoveryRequestPayload is JsonElement recoveryRequestPayload)
                {
                    try
                    {
                        state.Apply(intent.RequestKind, recoveryRequestPayload);
                    }
                    catch (ReceiptException)
                    {
                        // The protected request was structurally intact but not a valid
                        // completion for the replayed state. Do not recover a selector;
                        // the terminal intent still closes forward execution below.
                    }
                }

                JsonElement abortPayload = StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["reasonCode"] = "receipt-failure",
                    ["evidenceSha256"] = intent.EvidenceSha256,
                });
                ApplyJournalTransition(payload => state.Apply("abort", payload), abortPayload);
                index++;
                continue;
            }

            if (current.Record.Kind == "seal")
            {
                ApplyJournalTransition(state.ApplySeal, current.Record.Payload);
            }
            else
            {
                ApplyJournalTransition(
                    payload => state.Apply(current.Record.Kind, payload),
                    current.Record.Payload);
            }

            index++;
        }
    }

    private static AppendIntent ParseAppendIntent(JsonElement payload)
    {
        try
        {
            bool hasRecoveryRequestPayload =
                payload.ValueKind == JsonValueKind.Object &&
                payload.TryGetProperty("requestPayload", out _);
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                payload,
                hasRecoveryRequestPayload
                    ? [
                        "requestKind",
                        "requestPayloadSha256",
                        "evidenceSha256",
                        "requestPayload",
                    ]
                    : [
                        "requestKind",
                        "requestPayloadSha256",
                        "evidenceSha256",
                    ]);
            string requestKind = StrictJson.RequireString(value["requestKind"], 32);
            string requestPayloadSha256 = RequireJournalSha256(value["requestPayloadSha256"]);
            string evidenceSha256 = RequireJournalSha256(value["evidenceSha256"]);
            if ((requestKind == "mutation-complete") != hasRecoveryRequestPayload)
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }

            JsonElement? recoveryRequestPayload = null;
            if (hasRecoveryRequestPayload)
            {
                JsonElement requestPayload = value["requestPayload"];
                if (requestPayload.ValueKind != JsonValueKind.Object)
                {
                    throw new ReceiptException(Reason.JournalInvalid);
                }

                byte[] payloadCanonical = StrictJson.Canonicalize(requestPayload);
                try
                {
                    if (StrictJson.Sha256Hex(payloadCanonical) != requestPayloadSha256 ||
                        ComputeAppendIntentEvidence(requestKind, payloadCanonical) != evidenceSha256)
                    {
                        throw new ReceiptException(Reason.JournalInvalid);
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(payloadCanonical);
                }

                recoveryRequestPayload = requestPayload.Clone();
            }

            return new AppendIntent(
                requestKind,
                requestPayloadSha256,
                evidenceSha256,
                recoveryRequestPayload);
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
    }

    private static JsonElement ParseAndMatchAppendCommit(
        VerifiedRecord commitRecord,
        string intentRecordSha256,
        AppendIntent intent)
    {
        try
        {
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                commitRecord.Record.Payload,
                "intentRecordSha256",
                "requestKind",
                "requestPayloadSha256",
                "requestPayload");
            string committedIntentSha256 = RequireJournalSha256(value["intentRecordSha256"]);
            string requestKind = StrictJson.RequireString(value["requestKind"], 32);
            string requestPayloadSha256 = RequireJournalSha256(value["requestPayloadSha256"]);
            JsonElement requestPayload = value["requestPayload"];
            if (requestPayload.ValueKind != JsonValueKind.Object)
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }

            byte[] payloadCanonical = StrictJson.Canonicalize(requestPayload);
            try
            {
                string actualPayloadSha256 = StrictJson.Sha256Hex(payloadCanonical);
                string actualEvidenceSha256 = ComputeAppendIntentEvidence(requestKind, payloadCanonical);
                if (committedIntentSha256 != intentRecordSha256 ||
                    requestKind != intent.RequestKind ||
                    requestPayloadSha256 != intent.RequestPayloadSha256 ||
                    actualPayloadSha256 != intent.RequestPayloadSha256 ||
                    actualEvidenceSha256 != intent.EvidenceSha256)
                {
                    throw new ReceiptException(Reason.JournalInvalid);
                }

                if (intent.RecoveryRequestPayload is JsonElement recoveryRequestPayload)
                {
                    byte[] recoveryCanonical = StrictJson.Canonicalize(recoveryRequestPayload);
                    try
                    {
                        if (recoveryCanonical.Length != payloadCanonical.Length ||
                            !CryptographicOperations.FixedTimeEquals(
                                recoveryCanonical,
                                payloadCanonical))
                        {
                            throw new ReceiptException(Reason.JournalInvalid);
                        }
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(recoveryCanonical);
                    }
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payloadCanonical);
            }

            return requestPayload.Clone();
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
    }

    private static string RequireJournalSha256(JsonElement element)
    {
        string value = StrictJson.RequireString(element, 64);
        if (!ContractPatterns.IsSha256(value))
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        return value;
    }

    private static void ApplyJournalTransition(Action<JsonElement> apply, JsonElement payload)
    {
        try
        {
            apply(payload);
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
    }

    private string WriteRecord(
        string runPath,
        byte[] key,
        string manifestSha256,
        int sequence,
        string? previousSha256,
        string kind,
        JsonElement payload,
        AtomicRecordRole role = AtomicRecordRole.General)
    {
        if (sequence < 0 || sequence >= ContractConstants.JournalRecordMaximumCount)
        {
            throw new ReceiptException(Reason.StorageFailure);
        }

        byte[] payloadBytes = StrictJson.Canonicalize(payload);
        try
        {
            StoredRecord unsigned = new(
                ContractConstants.RecordSchema,
                manifestSha256,
                sequence,
                previousSha256,
                kind,
                StrictJson.Sha256Hex(payloadBytes),
                payload.Clone(),
                string.Empty);
            string hmac = ComputeRecordHmac(key, unsigned);
            StoredRecord complete = unsigned with { HmacSha256 = hmac };
            byte[] bytes = StrictJson.Canonicalize(StrictJson.ToElement(complete));
            string fullSha256 = StrictJson.Sha256Hex(bytes);
            bool mayHaveMutated = false;
            try
            {
                RecordSizeGuard.RequireWritable(bytes.Length);

                string finalPath = Path.Combine(runPath, RecordsName, RecordFileName(sequence));
                string tempPath = finalPath + ".tmp";
                if (CrashPoint == AtomicWriteCrashPoint.BeforeTempCreate ||
                    (role == AtomicRecordRole.AppendCommit &&
                     CrashPoint == AtomicWriteCrashPoint.BeforeCommitTempCreate))
                {
                    CrashPoint = AtomicWriteCrashPoint.None;
                    throw new ReceiptException(Reason.StorageFailure);
                }

                mayHaveMutated = true;
                WriteTemp(tempPath, bytes);
                if (CrashPoint == AtomicWriteCrashPoint.AfterTempFlush ||
                    (role == AtomicRecordRole.AppendCommit &&
                     CrashPoint == AtomicWriteCrashPoint.AfterCommitTempFlush))
                {
                    CrashPoint = AtomicWriteCrashPoint.None;
                    throw new ReceiptException(Reason.StorageFailure);
                }

                AtomicFile.MoveNoReplaceWriteThrough(tempPath, finalPath);
                ProtectedAcl.VerifyFile(finalPath);
                if (CrashPoint == AtomicWriteCrashPoint.AfterAtomicRename ||
                    (role == AtomicRecordRole.AppendCommit &&
                     CrashPoint == AtomicWriteCrashPoint.AfterCommitAtomicRename))
                {
                    CrashPoint = AtomicWriteCrashPoint.None;
                    throw new ReceiptException(Reason.StorageFailure);
                }
            }
            catch (ReceiptException exception) when (
                mayHaveMutated && !exception.ReceiptStoreMutated)
            {
                throw new ReceiptException(exception.Reason, receiptStoreMutated: true);
            }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException)
            {
                throw new ReceiptException(
                    Reason.StorageFailure,
                    receiptStoreMutated: mayHaveMutated);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
            return fullSha256;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payloadBytes);
        }
    }

    private static string ComputeAppendIntentEvidence(string requestKind, ReadOnlySpan<byte> payloadCanonical)
    {
        byte[] domain = Encoding.ASCII.GetBytes(AppendIntentEvidenceDomain);
        byte[] kind = Encoding.UTF8.GetBytes(requestKind);
        byte[] evidence = new byte[domain.Length + kind.Length + 1 + payloadCanonical.Length];
        try
        {
            domain.CopyTo(evidence, 0);
            kind.CopyTo(evidence, domain.Length);
            evidence[domain.Length + kind.Length] = 0;
            payloadCanonical.CopyTo(evidence.AsSpan(domain.Length + kind.Length + 1));
            return StrictJson.Sha256Hex(evidence);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(domain);
            CryptographicOperations.ZeroMemory(kind);
            CryptographicOperations.ZeroMemory(evidence);
        }
    }

    private static string ComputeRecordHmac(byte[] key, StoredRecord record)
    {
        JsonElement unsignedElement = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = record.Schema,
            ["manifestSha256"] = record.ManifestSha256,
            ["sequence"] = record.Sequence,
            ["previousRecordSha256"] = record.PreviousRecordSha256,
            ["kind"] = record.Kind,
            ["payloadSha256"] = record.PayloadSha256,
            ["payload"] = record.Payload,
        });
        byte[] canonical = StrictJson.Canonicalize(unsignedElement);
        byte[] domain = Encoding.ASCII.GetBytes(ContractConstants.HmacDomain);
        try
        {
            using HMACSHA256 hmac = new(key);
            hmac.TransformBlock(domain, 0, domain.Length, null, 0);
            hmac.TransformFinalBlock(canonical, 0, canonical.Length);
            return Convert.ToHexString(hmac.Hash!).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(domain);
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private StoredManifest BuildManifest(ManifestInput input)
    {
        return new StoredManifest(
            ContractConstants.ManifestSchema,
            input.RunId,
            input.SourceCommit,
            input.SourceTree,
            SourceClean: true,
            ProtectedAcl.CurrentOwnerSidSha256(),
            input.PackageSha256,
            input.ToolPins,
            input.ApprovedPinSetSha256,
            input.TargetScopeSha256,
            input.ProofPlanSha256,
            input.PreflightEvidenceSha256,
            input.PreflightEvidence.Clone(),
            input.SecurityBaseline.Clone(),
            input.AudioBaseline.Clone(),
            input.InitialResidue.Clone(),
            input.BaselineSha256,
            input.InitialResidueSha256,
            input.TrialMatrixSha256,
            ContractConstants.MutationPairs.Select(static pair =>
                new RollbackPair(pair.Forward, pair.Inverse)).ToArray());
    }

    private void ValidateManifestSizeBeforeRunCreation(ManifestInput input)
    {
        byte[] bytes = StrictJson.Canonicalize(StrictJson.ToElement(BuildManifest(input)));
        try
        {
            if (bytes.Length <= 0 || bytes.Length > ContractConstants.InitializeMaximumBytes)
            {
                throw new ReceiptException(Reason.InvalidRequest);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private void EnsureRootForInitialize()
    {
        ValidateProductionRoot();
        string? manualParent = Directory.GetParent(_root)?.FullName;
        if (manualParent is null)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        string cleanupTombstone = RootCleanupTombstonePath();
        string incompleteInitializationTombstone = IncompleteInitializationTombstonePath();
        if (File.Exists(cleanupTombstone) || Directory.Exists(cleanupTombstone) ||
            File.Exists(incompleteInitializationTombstone) ||
            Directory.Exists(incompleteInitializationTombstone) ||
            FindInitializationSiblingEntriesV4(
                IncompleteInitializationTombstoneSuffixV4 + "-").Length != 0 ||
            FindInitializationSiblingEntriesV4(
                InitializationStagingSuffixV4).Length != 0)
        {
            throw new ReceiptException(Reason.RunAlreadyExists);
        }

        PathGuard.RequireNoReparseComponents(manualParent);
        if (File.Exists(manualParent))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        if (Directory.Exists(manualParent))
        {
            ProtectedAcl.VerifyDirectory(manualParent);
        }
        else
        {
            Directory.CreateDirectory(manualParent);
            PathGuard.RequireNoReparseComponents(manualParent);
            ProtectedAcl.ProtectDirectory(manualParent);
        }
        if (File.Exists(_root))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        if (Directory.Exists(_root))
        {
            PathGuard.RequireNoReparseComponents(_root);
            ProtectedAcl.VerifyDirectory(_root);
        }
        else
        {
            Directory.CreateDirectory(_root);
            PathGuard.RequireNoReparseComponents(_root);
            ProtectedAcl.ProtectDirectory(_root);
        }

        string rootLock = Path.Combine(_root, RootLockName);
        if (!File.Exists(rootLock))
        {
            CreateEmptyFile(rootLock);
        }

        ValidateExistingRoot();
    }

    private void ValidateExistingRoot()
    {
        ValidateProductionRoot();
        PathGuard.RequireNoReparseComponents(_root);
        ProtectedAcl.VerifyDirectory(_root);
        string rootLock = Path.Combine(_root, RootLockName);
        if (!File.Exists(rootLock))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        PathGuard.RequireNoReparse(rootLock);
        ProtectedAcl.VerifyFile(rootLock);
    }

    private void ValidateProductionRoot()
    {
        if (!_production)
        {
            return;
        }

        string localAppData = Path.GetFullPath(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
        string exact = Path.GetFullPath(Path.Combine(localAppData, "WvacTest", "manual"));
        if (!StringComparer.OrdinalIgnoreCase.Equals(exact, _root))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
    }

    private void ValidateRootEntries(string? expectRunId)
    {
        string[] entries = Directory.GetFileSystemEntries(_root);
        if (entries.Length > 2)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        foreach (string entry in entries)
        {
            string name = Path.GetFileName(entry);
            PathGuard.RequireNoReparse(entry);
            if (name == RootLockName && File.Exists(entry))
            {
                continue;
            }

            if (Directory.Exists(entry) && ContractPatterns.IsUuidV4(name))
            {
                if (expectRunId is null || name != expectRunId)
                {
                    throw new ReceiptException(Reason.RunAlreadyExists);
                }

                continue;
            }

            throw new ReceiptException(Reason.UnsafeStorage);
        }
    }

    private void ValidateRootEntriesV4(string expectedRunId)
    {
        ValidateInitializationContainerV4(_root, allowCleanupProgress: false);
        string runPath = RunPath(expectedRunId);
        if (!Directory.Exists(runPath) || File.Exists(runPath))
        {
            throw new ReceiptException(Reason.RunNotFound);
        }
    }

    private static void ValidateInitializationContainerV4(
        string containerPath,
        bool allowCleanupProgress)
    {
        PathGuard.RequireNoReparseComponents(containerPath);
        ProtectedAcl.VerifyDirectory(containerPath);
        string[] entries = Directory.GetFileSystemEntries(containerPath);
        if (entries.Length > 3)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        int runCount = 0;
        foreach (string entry in entries)
        {
            string name = Path.GetFileName(entry);
            PathGuard.RequireNoReparse(entry);
            if ((name is RootLockName or InitializationIntentV4Name) &&
                File.Exists(entry))
            {
                ProtectedAcl.VerifyFile(entry);
                continue;
            }
            if (Directory.Exists(entry) && ContractPatterns.IsUuidV4(name))
            {
                runCount++;
                continue;
            }
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        if (runCount > 1 ||
            (!allowCleanupProgress &&
             (!File.Exists(Path.Combine(containerPath, InitializationIntentV4Name)) ||
              !File.Exists(Path.Combine(containerPath, RootLockName)))))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
    }

    private static void RequireOnlyExpectedInitializationRunV4(
        string containerPath,
        string expectedRunId,
        bool allowMissingRun)
    {
        string[] runPaths = Directory.GetFileSystemEntries(containerPath)
            .Where(Directory.Exists)
            .Where(entry => ContractPatterns.IsUuidV4(Path.GetFileName(entry)))
            .ToArray();
        if (runPaths.Length > 1 ||
            (runPaths.Length == 1 &&
             !string.Equals(
                 Path.GetFileName(runPaths[0]),
                 expectedRunId,
                 StringComparison.Ordinal)) ||
            (!allowMissingRun && runPaths.Length == 0))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
    }

    private void ValidateRunLayout(string runPath)
    {
        PathGuard.RequireNoReparseComponents(runPath);
        ProtectedAcl.VerifyDirectory(runPath);
        string[] expected = [RunLockName, RunMarkerName, ManifestName, KeyName, RecordsName, AssetsName];
        string[] entries = Directory.GetFileSystemEntries(runPath);
        if (entries.Length != expected.Length ||
            entries.Select(Path.GetFileName).Order(StringComparer.Ordinal).SequenceEqual(
                expected.Order(StringComparer.Ordinal),
                StringComparer.Ordinal) is false)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        foreach (string fileName in expected[..4])
        {
            string file = Path.Combine(runPath, fileName);
            if (!File.Exists(file))
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }

            PathGuard.RequireNoReparse(file);
            ProtectedAcl.VerifyFile(file);
        }

        string records = Path.Combine(runPath, RecordsName);
        if (!Directory.Exists(records))
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        PathGuard.RequireNoReparse(records);
        ProtectedAcl.VerifyDirectory(records);
        ValidateAssetsLayout(Path.Combine(runPath, AssetsName));
    }

    private static void ValidateIncompleteInitializationLayoutV4ForCleanup(
        string runPath)
    {
        PathGuard.RequireNoReparseComponents(runPath);
        ProtectedAcl.ProtectDirectory(runPath);
        string[] allowed =
            [RunLockName, RunMarkerName, ManifestName, KeyName, RecordsName, AssetsName];
        string[] entries = Directory.GetFileSystemEntries(runPath);
        if (entries.Any(entry =>
                !allowed.Contains(Path.GetFileName(entry), StringComparer.Ordinal)))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        foreach ((string Name, int MaximumBytes) item in new[]
        {
            (RunLockName, 0),
            (ManifestName, ContractConstants.InitializeMaximumBytes),
            (KeyName, ProtectedAssetMaximumBytes),
            (RunMarkerName, 512),
        })
        {
            string path = Path.Combine(runPath, item.Name);
            if (Directory.Exists(path))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            if (!File.Exists(path))
            {
                continue;
            }
            PathGuard.RequireNoReparse(path);
            FileInfo info = new(path);
            if (info.Length < 0 ||
                (item.MaximumBytes == 0
                    ? info.Length != 0
                    : info.Length > item.MaximumBytes))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            ProtectedAcl.ProtectFile(path);
        }

        string recordsPath = Path.Combine(runPath, RecordsName);
        if (File.Exists(recordsPath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        if (Directory.Exists(recordsPath))
        {
            PathGuard.RequireNoReparse(recordsPath);
            ProtectedAcl.ProtectDirectory(recordsPath);
            string[] records = Directory.GetFileSystemEntries(recordsPath);
            string allowedTemp = RecordFileName(0) + ".tmp";
            if (records.Length > 1 || records.Any(entry =>
                    Directory.Exists(entry) ||
                    !string.Equals(
                        Path.GetFileName(entry),
                        allowedTemp,
                        StringComparison.Ordinal)))
            {
                // The final record-zero path is never cleanup-authorized. It
                // becomes visible only through the journal's atomic rename.
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            foreach (string record in records)
            {
                PathGuard.RequireNoReparse(record);
                FileInfo info = new(record);
                if (info.Length < 0 || info.Length > ContractConstants.RecordMaximumBytes)
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }
                ProtectedAcl.ProtectFile(record);
            }
        }

        string assetsPath = Path.Combine(runPath, AssetsName);
        if (File.Exists(assetsPath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        if (Directory.Exists(assetsPath))
        {
            PathGuard.RequireNoReparse(assetsPath);
            ProtectedAcl.ProtectDirectory(assetsPath);
            string[] assets = Directory.GetFileSystemEntries(assetsPath);
            if (assets.Length > 1 || assets.Any(entry =>
                    Directory.Exists(entry) ||
                    Path.GetFileName(entry) is not
                        (DigestKeyAssetName or DigestKeyStagingName)))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            foreach (string asset in assets)
            {
                PathGuard.RequireNoReparse(asset);
                FileInfo info = new(asset);
                if (info.Length < 0 || info.Length > ProtectedAssetMaximumBytes)
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }
                ProtectedAcl.ProtectFile(asset);
            }
        }
    }

    private static void ValidateIncompleteInitializationLayout(
        string runPath,
        byte[]? expectedManifestBytes,
        bool requireRecoverableDigestKey,
        bool rejectAuthenticatedRecord,
        bool allowCleanupProgress)
    {
        PathGuard.RequireNoReparseComponents(runPath);
        ProtectedAcl.VerifyDirectory(runPath);
        string[] allowed =
            [RunLockName, RunMarkerName, ManifestName, KeyName, RecordsName, AssetsName];
        string[] entries = Directory.GetFileSystemEntries(runPath);
        if (entries.Any(entry =>
                !allowed.Contains(Path.GetFileName(entry), StringComparer.Ordinal)))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        string runLock = Path.Combine(runPath, RunLockName);
        string manifestPath = Path.Combine(runPath, ManifestName);
        string keyPath = Path.Combine(runPath, KeyName);
        string markerPath = Path.Combine(runPath, RunMarkerName);
        string recordsPath = Path.Combine(runPath, RecordsName);
        string assetsPath = Path.Combine(runPath, AssetsName);
        if (!allowCleanupProgress &&
            (!File.Exists(runLock) || !Directory.Exists(recordsPath) ||
             !Directory.Exists(assetsPath)))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        foreach (string file in new[] { runLock, manifestPath, keyPath, markerPath })
        {
            if (Directory.Exists(file))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            if (File.Exists(file))
            {
                PathGuard.RequireNoReparse(file);
                ProtectedAcl.VerifyFile(file);
            }
        }

        if (expectedManifestBytes is not null)
        {
            if (!File.Exists(manifestPath))
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }
            byte[] actualManifest = ReadBounded(
                manifestPath,
                ContractConstants.InitializeMaximumBytes);
            try
            {
                if (!actualManifest.AsSpan().SequenceEqual(expectedManifestBytes))
                {
                    throw new ReceiptException(Reason.JournalInvalid);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(actualManifest);
            }
        }

        bool keyPresent = File.Exists(keyPath);
        bool markerPresent = File.Exists(markerPath);
        if (markerPresent && !keyPresent)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        int recordCount = 0;
        if (Directory.Exists(recordsPath))
        {
            PathGuard.RequireNoReparse(recordsPath);
            ProtectedAcl.VerifyDirectory(recordsPath);
            string[] records = Directory.GetFileSystemEntries(recordsPath);
            if (records.Length > 1 || records.Any(Directory.Exists))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            if (records.Length == 1)
            {
                string record = records[0];
                string name = Path.GetFileName(record);
                if (name != RecordFileName(0) || rejectAuthenticatedRecord)
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }
                PathGuard.RequireNoReparse(record);
                ProtectedAcl.VerifyFile(record);
                byte[] recordBytes = ReadBounded(record, ContractConstants.RecordMaximumBytes);
                CryptographicOperations.ZeroMemory(recordBytes);
                recordCount = 1;
            }
        }
        else if (File.Exists(recordsPath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        if (recordCount != 0 && (!markerPresent || !keyPresent || !File.Exists(manifestPath)))
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        int digestCount = 0;
        if (Directory.Exists(assetsPath))
        {
            PathGuard.RequireNoReparse(assetsPath);
            ProtectedAcl.VerifyDirectory(assetsPath);
            string[] assets = Directory.GetFileSystemEntries(assetsPath);
            if (assets.Length > 1)
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
            foreach (string asset in assets)
            {
                string name = Path.GetFileName(asset);
                if (name is not (DigestKeyAssetName or DigestKeyStagingName) ||
                    !File.Exists(asset) || Directory.Exists(asset))
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }
                PathGuard.RequireNoReparse(asset);
                ProtectedAcl.VerifyFile(asset);
                FileInfo info = new(asset);
                if (info.Length <= 0 || info.Length > ProtectedAssetMaximumBytes)
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }
                digestCount++;
            }
        }
        else if (File.Exists(assetsPath))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        if (requireRecoverableDigestKey && digestCount != 1)
        {
            throw new ReceiptException(Reason.StorageFailure);
        }
    }

    private static void ValidateAssetsLayout(string assetsPath)
    {
        if (!Directory.Exists(assetsPath))
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        PathGuard.RequireNoReparse(assetsPath);
        ProtectedAcl.VerifyDirectory(assetsPath);
        string[] entries = Directory.GetFileSystemEntries(assetsPath);
        if (entries.Length > 5)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        int packageDirectoryCount = 0;
        foreach (string entry in entries)
        {
            string name = Path.GetFileName(entry);
            PathGuard.RequireNoReparse(entry);
            if (name is DigestKeyAssetName or DigestKeyStagingName or SelectorAssetName)
            {
                if (!File.Exists(entry))
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }

                ProtectedAcl.VerifyFile(entry);
                continue;
            }

            if ((name is PackageAssetName or PackageStagingName or PackageDeleteTombstoneName) &&
                Directory.Exists(entry))
            {
                packageDirectoryCount++;
                ValidatePackageDirectoryEntries(
                    entry,
                    allowPartial: true,
                    allowEmptyFiles: true);
                continue;
            }

            throw new ReceiptException(Reason.UnsafeStorage);
        }
        if (packageDirectoryCount > 1)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
        if (File.Exists(Path.Combine(assetsPath, DigestKeyAssetName)) &&
            File.Exists(Path.Combine(assetsPath, DigestKeyStagingName)))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
    }

    private static void ValidateRunLockPreOpen(string runPath)
    {
        PathGuard.RequireNoReparseComponents(runPath);
        ProtectedAcl.VerifyDirectory(runPath);
        string runLock = Path.Combine(runPath, RunLockName);
        if (!File.Exists(runLock))
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        PathGuard.RequireNoReparse(runLock);
        ProtectedAcl.VerifyFile(runLock);
    }

    private string RunPath(string runId)
    {
        if (!ContractPatterns.IsUuidV4(runId))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        string path = Path.GetFullPath(Path.Combine(_root, runId));
        string expectedParent = Path.GetFullPath(_root) + Path.DirectorySeparatorChar;
        if (!path.StartsWith(expectedParent, StringComparison.OrdinalIgnoreCase) ||
            !StringComparer.OrdinalIgnoreCase.Equals(Path.GetFileName(path), runId))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        return path;
    }

    private FileStream AcquireRootLock(bool create)
    {
        return AcquireLock(Path.Combine(_root, RootLockName), create);
    }

    private static FileStream AcquireRunLock(string runPath)
    {
        return AcquireLock(Path.Combine(runPath, RunLockName), create: false);
    }

    private static FileStream AcquireLock(string path, bool create)
    {
        try
        {
            return new FileStream(
                path,
                create ? FileMode.OpenOrCreate : FileMode.Open,
                FileAccess.ReadWrite,
                FileShare.None,
                bufferSize: 1,
                FileOptions.WriteThrough);
        }
        catch (IOException)
        {
            throw new ReceiptException(Reason.ConcurrentAccess);
        }
    }

    private static void CreateEmptyFile(string path)
    {
        using (FileStream stream = new(
                   path,
                   FileMode.CreateNew,
                   FileAccess.Write,
                   FileShare.None,
                   bufferSize: 1,
                   FileOptions.WriteThrough))
        {
            stream.Flush(flushToDisk: true);
        }

        ProtectedAcl.ProtectFile(path);
    }

    private static void WriteImmutable(string path, byte[] bytes)
    {
        using (FileStream stream = new(
                   path,
                   FileMode.CreateNew,
                   FileAccess.Write,
                   FileShare.None,
                   bufferSize: 4096,
                   FileOptions.WriteThrough))
        {
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
        }

        ProtectedAcl.ProtectFile(path);
    }

    private static void WriteTemp(string path, byte[] bytes)
    {
        using (FileStream stream = new(
                   path,
                   FileMode.CreateNew,
                   FileAccess.Write,
                   FileShare.None,
                   bufferSize: 4096,
                   FileOptions.WriteThrough))
        {
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
        }

        ProtectedAcl.ProtectFile(path);
    }

    private static byte[] ReadBounded(string path, int maximumBytes)
    {
        FileInfo info = new(path);
        if (!info.Exists || info.Length <= 0 || info.Length > maximumBytes)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        using FileStream stream = new(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 4096,
            FileOptions.SequentialScan);
        byte[] bytes = new byte[checked((int)info.Length)];
        stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new ReceiptException(Reason.JournalInvalid);
        }

        return bytes;
    }

    private static byte[] ReadBoundedAllowEmpty(string path, int maximumBytes)
    {
        FileInfo info = new(path);
        if (!info.Exists || info.Length > maximumBytes)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        using FileStream stream = new(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 4096,
            FileOptions.SequentialScan);
        byte[] bytes = new byte[checked((int)info.Length)];
        stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new ReceiptException(Reason.JournalInvalid);
        }
        return bytes;
    }

    private static string ParseMarker(byte[] bytes)
    {
        try
        {
            using JsonDocument document = StrictJson.Parse(bytes);
            byte[] canonical = StrictJson.Canonicalize(document.RootElement);
            bool exact;
            try
            {
                exact = bytes.AsSpan().SequenceEqual(canonical);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(canonical);
            }

            if (!exact)
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }

            Dictionary<string, JsonElement> value = StrictJson.RequireObject(document.RootElement, "schema", "runId");
            string runId = StrictJson.RequireString(value["runId"], 36);
            if (StrictJson.RequireString(value["schema"], 64) != ContractConstants.RunMarkerSchema ||
                !ContractPatterns.IsUuidV4(runId))
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }

            return runId;
        }
        catch (ReceiptException exception) when (exception.Reason == Reason.InvalidRequest)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
    }

    private static string RecordFileName(int sequence) => $"{sequence:D10}.json";
}

internal sealed record VerifiedRecord(StoredRecord Record, string FullSha256);

internal sealed record AppendIntent(
    string RequestKind,
    string RequestPayloadSha256,
    string EvidenceSha256,
    JsonElement? RecoveryRequestPayload);

internal static class StoredCodecs
{
    internal static StoredManifest ParseManifest(byte[] bytes)
    {
        try
        {
            return ParseManifestCore(bytes);
        }
        catch (ReceiptException exception) when (exception.Reason == Reason.InvalidRequest)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
    }

    private static StoredManifest ParseManifestCore(byte[] bytes)
    {
        using JsonDocument document = StrictJson.Parse(bytes);
        RequireCanonical(bytes, document.RootElement);
        Dictionary<string, JsonElement> root = StrictJson.RequireObject(
            document.RootElement,
            "schema",
            "runId",
            "sourceCommit",
            "sourceTree",
            "sourceClean",
            "ownerSidSha256",
            "packageSha256",
            "toolPins",
            "approvedPinSetSha256",
            "targetScopeSha256",
            "proofPlanSha256",
            "preflightEvidenceSha256",
            "preflightEvidence",
            "securityBaseline",
            "audioBaseline",
            "initialResidue",
            "baselineSha256",
            "initialResidueSha256",
            "trialMatrixSha256",
            "rollbackPlan");
        ManifestInput input = ManifestInput.Parse(StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = StrictJson.RequireString(root["schema"], 64),
            ["runId"] = StrictJson.RequireString(root["runId"], 36),
            ["approvedPinSetSha256"] = StrictJson.RequireString(root["approvedPinSetSha256"], 64),
            ["proofPlanSha256"] = StrictJson.RequireString(root["proofPlanSha256"], 64),
            ["preflightEvidence"] = root["preflightEvidence"],
        }));
        string ownerSid = ManifestInput.RequireSha256(root["ownerSidSha256"]);
        string matrix = ManifestInput.RequireSha256(root["trialMatrixSha256"]);
        if (!StrictJson.RequireBoolean(root["sourceClean"]) ||
            StrictJson.RequireString(root["sourceCommit"], 40) != input.SourceCommit ||
            StrictJson.RequireString(root["sourceTree"], 40) != input.SourceTree ||
            ManifestInput.RequireSha256(root["approvedPinSetSha256"]) != input.ApprovedPinSetSha256 ||
            ManifestInput.RequireSha256(root["targetScopeSha256"]) != input.TargetScopeSha256 ||
            ManifestInput.RequireSha256(root["proofPlanSha256"]) != input.ProofPlanSha256 ||
            ManifestInput.RequireSha256(root["preflightEvidenceSha256"]) != input.PreflightEvidenceSha256 ||
            ManifestInput.RequireSha256(root["baselineSha256"]) != input.BaselineSha256 ||
            ManifestInput.RequireSha256(root["initialResidueSha256"]) != input.InitialResidueSha256 ||
            !CanonicalEquals(root["securityBaseline"], input.SecurityBaseline) ||
            !CanonicalEquals(root["audioBaseline"], input.AudioBaseline) ||
            !CanonicalEquals(root["initialResidue"], input.InitialResidue) ||
            matrix != TrialMatrix.CanonicalSha256 || root["rollbackPlan"].ValueKind != JsonValueKind.Array ||
            root["rollbackPlan"].GetArrayLength() != ContractConstants.MutationPairs.Length)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        List<RollbackPair> rollback = [];
        int index = 0;
        foreach (JsonElement item in root["rollbackPlan"].EnumerateArray())
        {
            Dictionary<string, JsonElement> pair = StrictJson.RequireObject(item, "forwardId", "inverseId");
            (string expectedForward, string expectedInverse) = ContractConstants.MutationPairs[index++];
            string forward = StrictJson.RequireString(pair["forwardId"], 32);
            string inverse = StrictJson.RequireString(pair["inverseId"], 32);
            if (forward != expectedForward || inverse != expectedInverse)
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }

            rollback.Add(new RollbackPair(forward, inverse));
        }

        return new StoredManifest(
            ContractConstants.ManifestSchema,
            input.RunId,
            input.SourceCommit,
            input.SourceTree,
            SourceClean: true,
            ownerSid,
            input.PackageSha256,
            input.ToolPins,
            input.ApprovedPinSetSha256,
            input.TargetScopeSha256,
            input.ProofPlanSha256,
            input.PreflightEvidenceSha256,
            input.PreflightEvidence.Clone(),
            input.SecurityBaseline.Clone(),
            input.AudioBaseline.Clone(),
            input.InitialResidue.Clone(),
            input.BaselineSha256,
            input.InitialResidueSha256,
            matrix,
            rollback);
    }

    private static bool CanonicalEquals(JsonElement first, JsonElement second)
    {
        byte[] firstBytes = StrictJson.Canonicalize(first);
        byte[] secondBytes = StrictJson.Canonicalize(second);
        try
        {
            return firstBytes.Length == secondBytes.Length &&
                   CryptographicOperations.FixedTimeEquals(firstBytes, secondBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(firstBytes);
            CryptographicOperations.ZeroMemory(secondBytes);
        }
    }

    internal static StoredRecord ParseRecord(byte[] bytes)
    {
        try
        {
            return ParseRecordCore(bytes);
        }
        catch (ReceiptException exception) when (exception.Reason == Reason.InvalidRequest)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
    }

    private static StoredRecord ParseRecordCore(byte[] bytes)
    {
        using JsonDocument document = StrictJson.Parse(bytes);
        RequireCanonical(bytes, document.RootElement);
        Dictionary<string, JsonElement> root = StrictJson.RequireObject(
            document.RootElement,
            "schema",
            "manifestSha256",
            "sequence",
            "previousRecordSha256",
            "kind",
            "payloadSha256",
            "payload",
            "hmacSha256");
        string? previous = root["previousRecordSha256"].ValueKind == JsonValueKind.Null
            ? null
            : ManifestInput.RequireSha256(root["previousRecordSha256"]);
        string schema = StrictJson.RequireString(root["schema"], 64);
        string kind = StrictJson.RequireString(root["kind"], 32);
        if (schema != ContractConstants.RecordSchema)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        return new StoredRecord(
            schema,
            ManifestInput.RequireSha256(root["manifestSha256"]),
            StrictJson.RequireInteger(root["sequence"], 0, 255),
            previous,
            kind,
            ManifestInput.RequireSha256(root["payloadSha256"]),
            root["payload"].Clone(),
            ManifestInput.RequireSha256(root["hmacSha256"]));
    }

    private static void RequireCanonical(byte[] bytes, JsonElement element)
    {
        byte[] canonical = StrictJson.Canonicalize(element);
        try
        {
            if (!bytes.AsSpan().SequenceEqual(canonical))
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }
}
