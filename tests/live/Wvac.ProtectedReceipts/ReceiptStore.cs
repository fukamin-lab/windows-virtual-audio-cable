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

internal sealed record StoreOutcome(JournalState State, bool Mutated);

internal sealed class ReceiptStore
{
    private const string RootLockName = "manual.lock";
    private const string RunLockName = "run.lock";
    private const string RunMarkerName = "run.v1";
    private const string ManifestName = "manifest.v1.json";
    private const string KeyName = "key.dpapi";
    private const string RecordsName = "records";
    private const string AssetsName = "assets";
    private const string DigestKeyAssetName = "digest-key.dpapi";
    private const string SelectorAssetName = "endpoint-selector.v1.json";
    private const string PackageAssetName = "package";
    private const string AppendIntentKind = "append-intent";
    private const string AppendCommitKind = "append-commit";
    private const string AppendIntentEvidenceDomain = "WVAC_PROTECTED_APPEND_REJECTION_EVIDENCE_V1\0";
    private static readonly string[] PackageAssetFileNames = ["VirtualAudioCable.inf", "wvac.sys", "wvac.cat"];
    private readonly string _root;
    private readonly bool _production;

    internal ReceiptStore(string root, bool production)
    {
        _root = Path.GetFullPath(root);
        _production = production;
    }

    internal AtomicWriteCrashPoint CrashPoint { get; set; }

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

    internal StoreOutcome Initialize(ManifestInput input)
    {
        EnsureRootForInitialize();
        using FileStream rootLock = AcquireRootLock(create: true);
        ValidateRootEntries(expectRunId: null);

        string runPath = RunPath(input.RunId);
        if (Directory.Exists(runPath) || File.Exists(runPath))
        {
            throw new ReceiptException(Reason.RunAlreadyExists);
        }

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

        StoredManifest manifest = BuildManifest(input);
        byte[] manifestBytes = StrictJson.Canonicalize(StrictJson.ToElement(manifest));
        string manifestSha256 = StrictJson.Sha256Hex(manifestBytes);
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[]? protectedKey = null;
        try
        {
            protectedKey = CurrentUserDpapi.Protect(key);
            WriteImmutable(Path.Combine(runPath, ManifestName), manifestBytes);
            WriteImmutable(Path.Combine(runPath, KeyName), protectedKey);
            JsonElement marker = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["schema"] = ContractConstants.RunMarkerSchema,
                ["runId"] = input.RunId,
            });
            WriteImmutable(Path.Combine(runPath, RunMarkerName), StrictJson.Canonicalize(marker));

            JsonElement initialPayload = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["manifestSha256"] = manifestSha256,
            });
            WriteRecord(runPath, key, manifestSha256, sequence: 0, previousSha256: null, "run-manifest", initialPayload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (protectedKey is not null)
            {
                CryptographicOperations.ZeroMemory(protectedKey);
            }

            CryptographicOperations.ZeroMemory(manifestBytes);
        }

        JournalState state = LoadLocked(runPath);
        return new StoreOutcome(state, Mutated: true);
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

    internal StoreOutcome Append(AppendRequest request)
    {
        return MutateExisting(request.RunId, (runPath, key, state, records) =>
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
        });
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
        byte[] manifestBytes = ReadBounded(Path.Combine(runPath, ManifestName), 32 * 1024);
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
            input.TargetScopeSha256,
            input.BaselineSha256,
            input.InitialResidueSha256,
            input.TrialMatrixSha256,
            ContractConstants.MutationPairs.Select(static pair =>
                new RollbackPair(pair.Forward, pair.Inverse)).ToArray());
    }

    private void EnsureRootForInitialize()
    {
        ValidateProductionRoot();
        string? manualParent = Directory.GetParent(_root)?.FullName;
        if (manualParent is null)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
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

    private static void ValidateAssetsLayout(string assetsPath)
    {
        if (!Directory.Exists(assetsPath))
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        PathGuard.RequireNoReparse(assetsPath);
        ProtectedAcl.VerifyDirectory(assetsPath);
        string[] entries = Directory.GetFileSystemEntries(assetsPath);
        if (entries.Length > 3)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        foreach (string entry in entries)
        {
            string name = Path.GetFileName(entry);
            PathGuard.RequireNoReparse(entry);
            if (name is DigestKeyAssetName or SelectorAssetName)
            {
                if (!File.Exists(entry))
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }

                ProtectedAcl.VerifyFile(entry);
                continue;
            }

            if (name == PackageAssetName && Directory.Exists(entry))
            {
                ProtectedAcl.VerifyDirectory(entry);
                string[] packageEntries = Directory.GetFileSystemEntries(entry);
                if (packageEntries.Length != PackageAssetFileNames.Length ||
                    !packageEntries.Select(Path.GetFileName).Order(StringComparer.Ordinal).SequenceEqual(
                        PackageAssetFileNames.Order(StringComparer.Ordinal),
                        StringComparer.Ordinal))
                {
                    throw new ReceiptException(Reason.UnsafeStorage);
                }

                foreach (string packageFile in packageEntries)
                {
                    if (!File.Exists(packageFile))
                    {
                        throw new ReceiptException(Reason.UnsafeStorage);
                    }

                    PathGuard.RequireNoReparse(packageFile);
                    ProtectedAcl.VerifyFile(packageFile);
                }

                continue;
            }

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
            "targetScopeSha256",
            "baselineSha256",
            "initialResidueSha256",
            "trialMatrixSha256",
            "rollbackPlan");
        ManifestInput input = ManifestInput.Parse(StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = StrictJson.RequireString(root["schema"], 64),
            ["runId"] = StrictJson.RequireString(root["runId"], 36),
            ["sourceCommit"] = StrictJson.RequireString(root["sourceCommit"], 40),
            ["sourceTree"] = StrictJson.RequireString(root["sourceTree"], 40),
            ["sourceClean"] = StrictJson.RequireBoolean(root["sourceClean"]),
            ["packageSha256"] = root["packageSha256"],
            ["toolPins"] = root["toolPins"],
            ["targetScopeSha256"] = StrictJson.RequireString(root["targetScopeSha256"], 64),
            ["baselineSha256"] = StrictJson.RequireString(root["baselineSha256"], 64),
            ["initialResidueSha256"] = StrictJson.RequireString(root["initialResidueSha256"], 64),
            ["trialMatrixSha256"] = StrictJson.RequireString(root["trialMatrixSha256"], 64),
        }));
        string ownerSid = ManifestInput.RequireSha256(root["ownerSidSha256"]);
        string matrix = ManifestInput.RequireSha256(root["trialMatrixSha256"]);
        if (matrix != TrialMatrix.CanonicalSha256 || root["rollbackPlan"].ValueKind != JsonValueKind.Array ||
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
            input.TargetScopeSha256,
            input.BaselineSha256,
            input.InitialResidueSha256,
            matrix,
            rollback);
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
