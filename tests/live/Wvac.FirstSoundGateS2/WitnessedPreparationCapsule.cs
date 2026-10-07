using System.Security.Cryptography;

namespace Wvac.FirstSoundGateS2;

internal sealed record RecordedOrdinaryEndpoint(string EndpointId, string Flow, string State);
internal sealed record RecordedOrdinaryFrame(RecordedOrdinaryEndpoint[] Inventory, WitnessedAudioBaseline Audio)
{
    internal static WitnessedAudioBaseline FreezeAudio(WitnessedAudioBaseline audio) => new(
        audio.DefaultRoles.OrderBy(x => x.Flow + ":" + x.Role, StringComparer.Ordinal).Select(x => x with { }).ToArray(),
        audio.OrdinaryControls.OrderBy(x => x.EndpointId, StringComparer.Ordinal).Select(x => x with { }).ToArray());
    internal void Validate()
    {
        if (Inventory is null || Audio is null || Inventory.Length is < 1 or > 4096)
            throw new GateS2Exception("recorded_ordinary_invalid");
        Audio.Validate();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in Inventory)
        {
            if (item is null || !ids.Add(item.EndpointId) || item.Flow is not ("playback" or "recording") ||
                item.State is not ("Active" or "Disabled" or "NotPresent" or "Unplugged"))
                throw new GateS2Exception("recorded_ordinary_invalid");
            PrivateRecoveryCodec.RequirePrivateString(item.EndpointId, 512);
            if (item.EndpointId != item.EndpointId.ToUpperInvariant()) throw new GateS2Exception("recorded_ordinary_invalid");
        }
        if (!Inventory.Where(x => x.State == "Active").Select(x => x.EndpointId).ToHashSet(StringComparer.Ordinal)
                .SetEquals(Audio.OrdinaryControls.Select(x => x.EndpointId)) ||
            Audio.DefaultRoles.Any(x => !Inventory.Any(i => i.EndpointId == x.EndpointId &&
                i.Flow == x.Flow && i.State == "Active"))) throw new GateS2Exception("recorded_ordinary_invalid");
    }
    internal bool SameState(RecordedOrdinaryFrame other) => Audio.SameState(other.Audio) &&
        Inventory.OrderBy(x => x.EndpointId, StringComparer.Ordinal).SequenceEqual(
            other.Inventory.OrderBy(x => x.EndpointId, StringComparer.Ordinal));
}
internal sealed record RecordedOrdinarySamples(string FirstSampleId, DateTimeOffset FirstCapturedAtUtc,
    string SecondSampleId, DateTimeOffset SecondCapturedAtUtc, RecordedOrdinaryFrame First, RecordedOrdinaryFrame Second)
{
    internal void Validate()
    {
        RecoveryCard.RequireRunId(FirstSampleId); RecoveryCard.RequireRunId(SecondSampleId);
        if (FirstSampleId == SecondSampleId || FirstCapturedAtUtc == default ||
            FirstCapturedAtUtc.Offset != TimeSpan.Zero || SecondCapturedAtUtc.Offset != TimeSpan.Zero ||
            SecondCapturedAtUtc <= FirstCapturedAtUtc || First is null || Second is null)
            throw new GateS2Exception("recorded_samples_invalid");
        First.Validate(); Second.Validate();
        if (!First.SameState(Second)) throw new GateS2Exception("recorded_samples_invalid");
    }
}
internal sealed record RecordedPreparationBinding(string RunId, string ToolingCommit, string ToolingTree,
    string DriverCommit, string DriverTree, string Manifest, string Candidate, string Process,
    string HumanScope, string Scope, string PrivatePayloadDigest)
{
    internal static RecordedPreparationBinding From(WitnessedRecoveryPayload payload)
    {
        var canonical = payload with { Preparation = payload.Preparation with {
            First = payload.Preparation.First with { Audio = RecordedOrdinaryFrame.FreezeAudio(payload.Preparation.First.Audio) },
            Second = payload.Preparation.Second with { Audio = RecordedOrdinaryFrame.FreezeAudio(payload.Preparation.Second.Audio) } } };
        return new(payload.RunId, payload.ToolingCommit, payload.ToolingTree, payload.DriverCommit,
            payload.DriverTree, payload.ManifestSha256, payload.CandidateBindingSha256, payload.ProcessBindingSha256,
            payload.Scope.EvidenceSha256, payload.Scope.ScopeSha256, WitnessedRecoveryCodec.Digest(canonical));
    }
}
internal sealed record RecordedPreparationDocument(string Code, int Version, string CaptureMode,
    RecordedPreparationBinding Binding, RecordedOrdinarySamples Samples)
{
    internal const string DocumentCode = "WVAC_RECORDED_ORDINARY_PREPARATION_V1";
    internal void Validate()
    {
        if (Code != DocumentCode || Version != 1 || CaptureMode is not ("native_api" or "software") ||
            Binding is null || Samples is null) throw new GateS2Exception("recorded_preparation_invalid");
        RecoveryCard.RequireRunId(Binding.RunId);
        foreach (string value in new[] { Binding.ToolingCommit, Binding.ToolingTree, Binding.DriverCommit, Binding.DriverTree })
            RecoveryCard.RequireGitObjectId(value);
        foreach (string value in new[] { Binding.Manifest, Binding.Candidate, Binding.Process, Binding.HumanScope,
            Binding.Scope, Binding.PrivatePayloadDigest }) RecoveryCard.RequireSha(value);
        Samples.Validate();
    }
}

// Historical data only. No method reconstructs preparation/session/native-origin or action authority.
internal sealed class RecordedOrdinaryPreparation
{
    private readonly RecordedPreparationDocument _document;
    internal RecordedOrdinaryPreparation(RecordedPreparationDocument document) { _document = document; }
    internal bool Matches(WitnessedOwnershipAudioFrame frame) => _document.Samples.Second.SameState(frame.Snapshot());
    internal object PublicDetails => new { code = RecordedPreparationDocument.DocumentCode,
        historicalOnly = true, currentCustodyVerified = false, nativeOriginVerified = false,
        signatureVerified = false, liveAdmission = false, approvalIssued = false };
    public override string ToString() => nameof(RecordedOrdinaryPreparation);
}

internal static class WitnessedPreparationPublisher
{
    internal static RecordedOrdinaryPreparation PublishNative(RecoveryCardStore cards,
        WitnessedPreparationCapsuleStore capsules, string runId, WitnessedOwnershipPreparation preparation,
        WitnessedProcessSession process) => capsules.PublishNative(cards, runId, preparation, process);
    internal static RecordedOrdinaryPreparation PublishForSoftwareVerification(RecoveryCardStore cards,
        WitnessedPreparationCapsuleStore capsules, string runId, WitnessedOwnershipPreparation preparation,
        WitnessedProcessSession process) => capsules.PublishSoftware(cards, runId, preparation, process);

}

// Separate fixed store: V1 run directories retain their exact one-file contract. Saved evidence has no GC.
internal sealed class WitnessedPreparationCapsuleStore
{
    private const string FileName = "ordinary-preparation.json";
    private const string EnvelopeCode = "WVAC_RECORDED_ORDINARY_ENVELOPE_V1";
    private const int MaximumBytes = 256 * 1024;
    private readonly string _root;
    private readonly Action<string>? _softwareFault;
    internal bool IsSoftware { get; }
    private WitnessedPreparationCapsuleStore(string root, bool software, Action<string>? fault)
    { _root = Path.GetFullPath(root); IsSoftware = software; _softwareFault = fault; PathGuard.RequireNoReparseComponents(_root); }
    internal static WitnessedPreparationCapsuleStore Production()
    {
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(local)) throw new GateS2Exception("unsafe_storage");
        return new(Path.Combine(local, "WvacTest", "ordinary-preparations"), false, null);
    }
    internal static WitnessedPreparationCapsuleStore ForSoftwareVerification(RecoveryCardStore cards, Action<string>? fault = null) =>
        new(Path.Combine(cards.RootForSoftwareVerification, "ordinary-preparation-capsules"), true, fault);
    internal string PathForSoftwareVerification(string runId) => IsSoftware ? Destination(runId) :
        throw new GateS2Exception("unsafe_synthetic_root");
    private string DirectoryFor(string runId) => Path.Combine(_root, RecoveryCard.RequireRunId(runId));
    private string Destination(string runId) => Path.Combine(DirectoryFor(runId), FileName);
    private sealed record Envelope(string Code, string RunId, string ProtectedValue);

    internal RecordedOrdinaryPreparation PublishNative(RecoveryCardStore cards, string runId,
        WitnessedOwnershipPreparation preparation, WitnessedProcessSession process) =>
        Publish(cards, runId, preparation, process, native: true);
    internal RecordedOrdinaryPreparation PublishSoftware(RecoveryCardStore cards, string runId,
        WitnessedOwnershipPreparation preparation, WitnessedProcessSession process) =>
        Publish(cards, runId, preparation, process, native: false);
    private RecordedOrdinaryPreparation Publish(RecoveryCardStore cards, string runId, WitnessedOwnershipPreparation preparation,
        WitnessedProcessSession process, bool native)
    {
        if (cards.IsSyntheticTestStore == native || IsSoftware == native || preparation.NativeCaptured != native ||
            !ReferenceEquals(preparation.ProcessSession, process)) throw new GateS2Exception("recorded_preparation_origin_invalid");
        using var custody = process.BorrowForOwnership(native);
        preparation.BeginRecordAttempt(); preparation.RequireRecordFresh();
        using var lease = cards.AcquireLease(runId);
        var card = cards.Load(runId);
        if (!card.IsWitnessed || card.Payload.Revision != 0 || card.Payload.ForwardClosed ||
            card.Payload.Steps.Any(x => x.State != RecoveryCard.NotStarted))
            throw new GateS2Exception("recorded_preparation_initial_card_required");
        var actual = process.PreparationBinding;
        var samples = preparation.RecordSamples(); samples.Validate();
        var binding = card.ConsumeWitnessedRecoveryState(state => {
            if (state.Payload.ToolingCommit != actual.Tooling.Commit || state.Payload.ToolingTree != actual.Tooling.Tree ||
                state.Payload.CandidateBindingSha256 != actual.Candidate || state.Payload.ProcessBindingSha256 != actual.Process ||
                !state.Payload.Preparation.First.Audio.SameState(samples.First.Audio) ||
                !state.Payload.Preparation.Second.Audio.SameState(samples.Second.Audio))
                throw new GateS2Exception("recorded_preparation_card_binding_invalid");
            return RecordedPreparationBinding.From(state.Payload);
        });
        preparation.RequireRecordBinding(binding);
        var document = new RecordedPreparationDocument(RecordedPreparationDocument.DocumentCode, 1,
            native ? "native_api" : "software", binding, samples);
        document.Validate();
        return custody.Publish(() => {
            WriteOnce(document, () => { preparation.RequireRecordFresh(); custody.RequireCurrent(); });
            var readback = ReadRecordedForCardCore(cards, runId);
            preparation.RequireRecordFresh();
            return readback;
        });
    }

    private void WriteOnce(RecordedPreparationDocument document, Action requireCurrent)
    {
        document.Validate();
        string directory = DirectoryFor(document.Binding.RunId), destination = Destination(document.Binding.RunId);
        PathGuard.RequireNoReparseComponents(directory);
        // Partial directory/file means an attempt exists. Never delete it to retry or replace saved data.
        if (Directory.Exists(directory) || File.Exists(directory)) throw new GateS2Exception("recorded_preparation_already_attempted");
        byte[] clear = WitnessedRecoveryCodec.Encode(document), encrypted = [], envelope = [];
        string temporary = Path.Combine(directory, ".ordinary-preparation." + Guid.NewGuid().ToString("N") + ".tmp");
        bool createdTemporary = false;
        try
        {
            _ = WitnessedRecoveryCodec.Decode<RecordedPreparationDocument>(clear);
            encrypted = CurrentUserDpapi.Protect(clear);
            envelope = WitnessedRecoveryCodec.Encode(new Envelope(EnvelopeCode, document.Binding.RunId, Convert.ToBase64String(encrypted)));
            if (envelope.Length > MaximumBytes) throw new GateS2Exception("recorded_preparation_too_large");
            _ = WitnessedRecoveryCodec.Decode<Envelope>(envelope);
            requireCurrent();
            string? parent = _root;
            while (parent is not null && !Directory.Exists(parent)) parent = Path.GetDirectoryName(parent);
            if (parent is null) throw new GateS2Exception("storage_failure");
            PathGuard.RequireNoReparseComponents(parent);
            if (!Directory.Exists(_root)) { Directory.CreateDirectory(_root); ProtectedAcl.ProtectDirectory(_root); }
            else ProtectedAcl.VerifyDirectory(_root);
            Directory.CreateDirectory(directory); ProtectedAcl.ProtectDirectory(directory);
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            { createdTemporary = true; stream.Write(envelope); stream.Flush(true); }
            ProtectedAcl.ProtectFile(temporary);
            _softwareFault?.Invoke("before_commit"); requireCurrent();
            AtomicFile.MoveWriteThrough(temporary, destination, replace: false);
            _softwareFault?.Invoke("after_commit");
            ProtectedAcl.VerifyFile(destination);
            PathGuard.RequireNoReparseComponents(destination);
        }
        finally
        {
            try
            {
            if (createdTemporary && File.Exists(temporary))
            {
                PathGuard.RequireNoReparseComponents(temporary);
                byte[] retained = File.ReadAllBytes(temporary);
                try {
                    if (!retained.AsSpan().SequenceEqual(envelope)) throw new GateS2Exception("recorded_preparation_cleanup_unconfirmed");
                    File.Delete(temporary);
                    if (File.Exists(temporary)) throw new GateS2Exception("recorded_preparation_cleanup_unconfirmed");
                }
                finally { CryptographicOperations.ZeroMemory(retained); }
            }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(clear); CryptographicOperations.ZeroMemory(encrypted);
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
    }
    internal RecordedOrdinaryPreparation ReadRecordedForCard(RecoveryCardStore cards, string runId)
    { using var lease = cards.AcquireLease(runId); return ReadRecordedForCardCore(cards, runId); }
    private RecordedOrdinaryPreparation ReadRecordedForCardCore(RecoveryCardStore cards, string runId)
    {
        if (cards.IsSyntheticTestStore != IsSoftware) throw new GateS2Exception("recorded_preparation_origin_invalid");
        var expected = cards.Load(runId).ConsumeWitnessedRecoveryState(state => (
            Binding: RecordedPreparationBinding.From(state.Payload),
            First: RecordedOrdinaryFrame.FreezeAudio(state.Payload.Preparation.First.Audio),
            Second: RecordedOrdinaryFrame.FreezeAudio(state.Payload.Preparation.Second.Audio)));
        string directory = DirectoryFor(runId), destination = Destination(runId);
        PathGuard.RequireNoReparseComponents(destination);
        ProtectedAcl.VerifyDirectory(_root); ProtectedAcl.VerifyDirectory(directory); ProtectedAcl.VerifyFile(destination);
        string[] entries = Directory.GetFileSystemEntries(directory);
        if (entries.Length != 1 || !string.Equals(Path.GetFileName(entries[0]), FileName, StringComparison.Ordinal))
            throw new GateS2Exception("recorded_preparation_storage_invalid");
        byte[] bytes = [], encrypted = [], clear = [];
        try
        {
            using (var stream = new FileStream(destination, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (stream.Length is < 1 or > MaximumBytes) throw new GateS2Exception("recorded_preparation_too_large");
                bytes = new byte[checked((int)stream.Length)]; stream.ReadExactly(bytes);
                if (stream.ReadByte() != -1) throw new GateS2Exception("recorded_preparation_storage_invalid");
            }
            var envelope = WitnessedRecoveryCodec.Decode<Envelope>(bytes);
            if (envelope.Code != EnvelopeCode || envelope.RunId != runId) throw new GateS2Exception("recorded_preparation_binding_invalid");
            encrypted = Convert.FromBase64String(envelope.ProtectedValue); clear = CurrentUserDpapi.Unprotect(encrypted);
            var document = WitnessedRecoveryCodec.Decode<RecordedPreparationDocument>(clear); document.Validate();
            if (document.Binding != expected.Binding || document.CaptureMode != (IsSoftware ? "software" : "native_api") ||
                !document.Samples.First.Audio.SameState(expected.First) ||
                !document.Samples.Second.Audio.SameState(expected.Second))
                throw new GateS2Exception("recorded_preparation_binding_invalid");
            _softwareFault?.Invoke("after_readback");
            return new(document);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException && exception is not GateS2Exception)
        { throw new GateS2Exception("recorded_preparation_invalid"); }
        finally { CryptographicOperations.ZeroMemory(bytes); CryptographicOperations.ZeroMemory(encrypted); CryptographicOperations.ZeroMemory(clear); }
    }
}
