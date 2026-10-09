using System.Security.Cryptography;

namespace Wvac.FirstSoundGateS2;

internal sealed record SecurityObservationRecordBinding(string ToolingCommit, string ToolingTree, string CandidateSha256,
    string CustodySha256, string ProducerSourceSha256, string BuilderSourceSha256);
internal sealed record SecurityObservationRecordDocument(string Code, int Version, string CaptureMode,
    SecurityObservationRecordBinding Binding, SoftwareSecurityObservationPair.Sample First,
    SoftwareSecurityObservationPair.Sample Second)
{
    internal const string DocumentCode = "WVAC_RECORDED_SECURITY_OBSERVATIONS_V1";
    internal void Validate()
    {
        if (Code != DocumentCode || Version != 1 || CaptureMode != "software_runner" || Binding is null || First is null || Second is null)
            throw new GateS2Exception("security_record_invalid");
        RecoveryCard.RequireGitObjectId(Binding.ToolingCommit); RecoveryCard.RequireGitObjectId(Binding.ToolingTree);
        foreach (var hash in new[] { Binding.CandidateSha256, Binding.CustodySha256,
            Binding.ProducerSourceSha256, Binding.BuilderSourceSha256 }) RecoveryCard.RequireSha(hash);
        foreach (var sample in new[] { First, Second })
        {
            RecoveryCard.RequireRunId(sample.SampleId); RecoveryCard.RequireRunId(sample.InvocationId!);
            RecoveryCard.RequireSha(sample.ResultSha256!);
            if (sample.CustodySha256 != Binding.CustodySha256 || sample.StartedAtUtc == default ||
                sample.StartedAtUtc.Offset != TimeSpan.Zero || sample.CapturedAtUtc.Offset != TimeSpan.Zero ||
                sample.CapturedAtUtc <= sample.StartedAtUtc || sample.CapturedAtUtc - sample.StartedAtUtc > TimeSpan.FromMinutes(5) ||
                sample.Data is null || sample.Data.BootTimeUtc == default || sample.Data.BootTimeUtc.Offset != TimeSpan.Zero ||
                sample.Data.BootTimeUtc > sample.StartedAtUtc || sample.Data.BitLockerEncryptionPercentage is < 0 or > 100 ||
                sample.Data.BitLockerProtection is not ("on" or "off") ||
                sample.Data.BitLockerVolumeStatus is not ("FullyEncrypted" or "FullyDecrypted" or "EncryptionInProgress" or
                    "DecryptionInProgress" or "EncryptionPaused" or "DecryptionPaused") ||
                sample.Data.BitLockerLockStatus is not ("Locked" or "Unlocked") ||
                !Enum.IsDefined(sample.Data.TestSigning) || !Enum.IsDefined(sample.Data.NoIntegrityChecks))
                throw new GateS2Exception("security_record_invalid");
            RecoveryCard.RequireSha(sample.Data.VolumeIdentitySha256);
        }
        if (First.InvocationId == Second.InvocationId || First.SampleId == Second.SampleId ||
            Second.StartedAtUtc < First.CapturedAtUtc || Second.CapturedAtUtc <= First.CapturedAtUtc || First.Data != Second.Data)
            throw new GateS2Exception("security_record_invalid");
    }
}

// Restart exposes historical data only. There is no conversion to custody, baseline, card, or token.
internal sealed class RecordedSecurityObservations(SecurityObservationRecordDocument document)
{
    internal bool Matches(SoftwareSecurityObservationPair pair) => document.First == pair.First && document.Second == pair.Second;
    internal object PublicDetails => new { historicalOnly = true, currentCustodyVerified = false, nativeOriginVerified = false,
        sourceBuildProvenanceVerified = false, recoveryAccessProven = false, liveAdmission = false, approvalIssued = false };
    public override string ToString() => nameof(RecordedSecurityObservations);
}

// Dedicated fixed directory; ordinary preparation and card directory formats are unchanged.
// There is deliberately no production publisher while native execution/admission remain blocked.
internal sealed class SecurityObservationRecordStore
{
    private const string FileName = "security-observations.json", EnvelopeCode = "WVAC_SECURITY_OBSERVATIONS_ENVELOPE_V1";
    private const int MaximumBytes = 128 * 1024;
    private readonly string _root;
    private readonly Action<string>? _fault;
    private SecurityObservationRecordStore(string root, Action<string>? fault)
    { _root = Path.GetFullPath(root); _fault = fault; PathGuard.RequireNoReparseComponents(_root); }
    internal static SecurityObservationRecordStore ForSoftwareVerification(RecoveryCardStore store, Action<string>? fault = null) =>
        new(Path.Combine(store.RootForSoftwareVerification, "security-observation-records"), fault);
    private string DirectoryFor(string id) => Path.Combine(_root, RecoveryCard.RequireRunId(id));
    internal string PathForSoftwareVerification(string id) => Path.Combine(DirectoryFor(id), FileName);
    private sealed record Envelope(string Code, string RecordId, string ProtectedValue);

    internal RecordedSecurityObservations Publish(SoftwareSecurityObservationCollector collector, SoftwareSecurityObservationPair pair) =>
        collector.ConsumeRecordAttempt(pair, requireCurrent => WriteOnce(pair, collector.RecordBinding, requireCurrent));

    private RecordedSecurityObservations WriteOnce(SoftwareSecurityObservationPair pair,
        SecurityObservationRecordBinding binding, Action requireCurrent)
    {
        var document = new SecurityObservationRecordDocument(SecurityObservationRecordDocument.DocumentCode, 1,
            "software_runner", binding, pair.First, pair.Second);
        document.Validate();
        string id = pair.First.InvocationId!, directory = DirectoryFor(id), destination = PathForSoftwareVerification(id);
        PathGuard.RequireNoReparseComponents(directory);
        if (Directory.Exists(directory) || File.Exists(directory)) throw new GateS2Exception("security_record_already_attempted");
        byte[] clear = WitnessedRecoveryCodec.Encode(document), encrypted = [], envelope = [];
        try
        {
            encrypted = CurrentUserDpapi.Protect(clear);
            envelope = WitnessedRecoveryCodec.Encode(new Envelope(EnvelopeCode, id, Convert.ToBase64String(encrypted)));
            if (envelope.Length > MaximumBytes) throw new GateS2Exception("security_record_too_large");
            requireCurrent();
            if (!Directory.Exists(_root)) { Directory.CreateDirectory(_root); ProtectedAcl.ProtectDirectory(_root); }
            else ProtectedAcl.VerifyDirectory(_root);
            Directory.CreateDirectory(directory); ProtectedAcl.ProtectDirectory(directory);
            string partial = Path.Combine(directory, ".security-observations.partial");
            using (var stream = new FileStream(partial, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            { stream.Write(envelope); stream.Flush(true); }
            ProtectedAcl.ProtectFile(partial);
            _fault?.Invoke("before_commit"); requireCurrent();
            AtomicFile.MoveWriteThrough(partial, destination, replace: false);
            _fault?.Invoke("after_commit"); requireCurrent();
            var saved = ReadHistorical(id);
            _fault?.Invoke("after_readback"); requireCurrent();
            if (!saved.Matches(pair)) throw new GateS2Exception("security_record_binding_invalid");
            return saved;
        }
        // Keep attempted directories, partial files, and committed files on failure. Never retry/replace/delete.
        finally { CryptographicOperations.ZeroMemory(clear); CryptographicOperations.ZeroMemory(encrypted); CryptographicOperations.ZeroMemory(envelope); }
    }
    internal RecordedSecurityObservations ReadHistorical(string id)
    {
        string path = PathForSoftwareVerification(id), directory = DirectoryFor(id);
        PathGuard.RequireNoReparseComponents(path);
        ProtectedAcl.VerifyDirectory(_root); ProtectedAcl.VerifyDirectory(directory); ProtectedAcl.VerifyFile(path);
        var entries = Directory.GetFileSystemEntries(directory);
        if (entries.Length != 1 || Path.GetFileName(entries[0]) != FileName) throw new GateS2Exception("security_record_storage_invalid");
        byte[] bytes = [], clear = [], encrypted = [];
        try
        {
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (stream.Length is < 1 or > MaximumBytes) throw new GateS2Exception("security_record_too_large");
                bytes = new byte[checked((int)stream.Length)]; stream.ReadExactly(bytes);
                if (stream.ReadByte() != -1) throw new GateS2Exception("security_record_storage_invalid");
            }
            var envelope = WitnessedRecoveryCodec.Decode<Envelope>(bytes);
            if (envelope.Code != EnvelopeCode || envelope.RecordId != id) throw new GateS2Exception("security_record_binding_invalid");
            encrypted = Convert.FromBase64String(envelope.ProtectedValue); clear = CurrentUserDpapi.Unprotect(encrypted);
            var document = WitnessedRecoveryCodec.Decode<SecurityObservationRecordDocument>(clear); document.Validate();
            if (document.First.InvocationId != id) throw new GateS2Exception("security_record_binding_invalid");
            return new(document);
        }
        catch (Exception error) when (error is not GateS2Exception and not OutOfMemoryException)
        { throw new GateS2Exception("security_record_invalid"); }
        finally { CryptographicOperations.ZeroMemory(bytes); CryptographicOperations.ZeroMemory(clear); CryptographicOperations.ZeroMemory(encrypted); }
    }
}
