using System.Security.Cryptography;
using System.Text;

namespace Wvac.FirstSoundGateS2;

// Materializes recovery bindings only. It cannot enable A1/L0 or authorize an OS/audio action.
internal static class WitnessedRecoveryMaterializer
{
    internal static string CandidateBinding(WitnessedToolingSource tooling) =>
        RecoveryCard.Sha256Hex(Encoding.UTF8.GetBytes(string.Join('\0', new[] {
            WitnessedArtifactCandidateProfile.DigestDomain, WitnessedArtifactCandidateProfile.Code,
            WitnessedArtifactCandidateProfile.DriverSourceCommit, WitnessedArtifactCandidateProfile.DriverSourceTree,
            WitnessedArtifactCandidateProfile.ManifestSha256, tooling.Commit, tooling.Tree,
        }.Concat(WitnessedArtifactCandidateProfile.Files.Select(file => $"{file.Path}:{file.Sha256}:{file.Bytes}")))));

    internal static string ScopeBinding(string runId, string commit, string tree,
        string candidateBinding, string processBinding, string scopeEvidence) => WitnessedRecoveryCodec.Digest(new
        {
            domain = "WVAC_WITNESSED_SCOPE_BINDING_V1", runId, commit, tree, candidateBinding, processBinding, scopeEvidence,
            target = "Root\\FukaminVirtualAudioCable", service = "wvac", maxInstalls = 1,
            operations = RecoveryCard.Operations.Select(operation => operation.Name),
            recoveryOnly = true,
        });

    internal static WitnessedRecoveryMaterialization MaterializeRecoveryOnly(RecoveryCardStore store,
        WitnessedArtifactCandidate candidate, WitnessedPreparationPair preparation,
        string humanScopeEvidenceSha256, string processBindingSha256)
    {
        ArgumentNullException.ThrowIfNull(store); ArgumentNullException.ThrowIfNull(candidate);
        // Caller-provided pair/digest is a software contract, not production preparation provenance.
        if (!store.IsSyntheticTestStore) throw new GateS2Exception("witnessed_native_preparation_unavailable");
        RecoveryCard.RequireSha(humanScopeEvidenceSha256);
        RecoveryCard.RequireSha(processBindingSha256);
        WitnessedRecoveryPayload.RequirePair(preparation, requireFresh: true);
        candidate.RequireCurrent();
        WitnessedToolingSource tooling = candidate.ToolingSource;
        string binding = candidate.BindingSha256;
        if (binding != CandidateBinding(tooling)) throw new GateS2Exception("witnessed_candidate_binding_invalid");
        string runId = Guid.NewGuid().ToString("D");
        string compact = runId.Replace("-", "", StringComparison.Ordinal);
        var payload = new WitnessedRecoveryPayload(WitnessedRecoveryPayload.PayloadCode, 1, runId,
            tooling.Commit, tooling.Tree, WitnessedArtifactCandidateProfile.DriverSourceCommit,
            WitnessedArtifactCandidateProfile.DriverSourceTree, WitnessedArtifactCandidateProfile.ManifestSha256,
            binding, processBindingSha256, new(humanScopeEvidenceSha256, ScopeBinding(runId, tooling.Commit, tooling.Tree,
                binding, processBindingSha256, humanScopeEvidenceSha256)), preparation, new PrivatePlannedSelectorsV1
            {
                DeviceInstanceId = $"ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_{compact.ToUpperInvariant()}",
                HardwareId = "Root\\FukaminVirtualAudioCable", ServiceName = "wvac",
                CertificateSubject = $"CN=WVAC Test {runId}", CertificateFriendlyName = $"WVAC Test {runId}",
                CertificateKeyContainerName = $"WVAC_Test_Key_{compact}",
            });
        // Decode/validate a canonical copy before persistence; no retained caller-mutable arrays.
        using RecoveryCardLease lease = store.AcquireLease(runId);
        candidate.RequireCurrent();
        RecoveryCard card = RecoveryCard.CreateWitnessed(payload);
        store.Create(card);
        RecoveryCard readback = store.Load(runId);
        if (!readback.IsWitnessed || readback.Payload.Revision != 0 ||
            readback.ConsumeWitnessedRecoveryState(state => state.Payload.CandidateBindingSha256) != binding)
            throw new GateS2Exception("witnessed_materialization_readback_failed");
        candidate.RequireCurrent();
        return new(runId, binding);
    }
}
internal sealed record WitnessedRecoveryMaterialization(string RunId, string CandidateBindingSha256)
{
    internal bool LiveAdmission => false;
    internal object PublicDetails => new
    {
        code = "WVAC_WITNESSED_RECOVERY_MATERIALIZATION_V1",
        runIdSha256 = RecoveryCard.Sha256Hex(Encoding.UTF8.GetBytes(RunId)),
        candidateBindingSha256 = CandidateBindingSha256,
        recoveryOnly = true, liveAdmission = false, approvalIssued = false,
    };
    public override string ToString() => nameof(WitnessedRecoveryMaterialization);
}
