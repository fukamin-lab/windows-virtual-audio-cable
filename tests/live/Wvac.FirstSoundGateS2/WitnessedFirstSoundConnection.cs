using System.Security.Cryptography;
using System.Text;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// Supplied by a later prepared, exact-scope materializer, not derived from the recovery card.
// This record and the recovery card are bindings, not approval issuers.
internal sealed record WitnessedFirstSoundBinding(string RunId, string SourceCommit, string SourceTree,
    string ArtifactManifestSha256, string ApprovalDigest, string ProcessPinSetSha256,
    string DeviceInstanceId, string PublishedInf)
{
    internal void RequireCard(RecoveryCard card)
    {
        if (card.Payload.RunId != RunId || card.Payload.SourceCommit != SourceCommit ||
            card.Payload.SourceTree != SourceTree || card.Payload.ArtifactManifestSha256 != ArtifactManifestSha256 ||
            card.Payload.ApprovalDigest != ApprovalDigest)
            throw new GateS2Exception("first_sound_binding_mismatch");
    }
    public override string ToString() => nameof(WitnessedFirstSoundBinding);
}

internal interface IFirstSoundSoftwareSession : IFirstSoundProcessSession
{
    string PinSetSha256 { get; }
}

// The audio edge is implemented here. Platform operations remain a fixed injected connection;
// no production platform materializer, activation switch, approval or live CLI is introduced.
internal sealed class WitnessedFirstSoundConnection : IFirstSoundConnection, IWitnessedRecoveryConnection, IDisposable
{
    private readonly RecoveryCardStore _store;
    private readonly WitnessedFirstSoundBinding _binding;
    private readonly IFirstSoundConnection _platform;
    private readonly FirstSoundProcessPort _audio;
    private readonly Func<string> _readProcessPin;
    private readonly bool _realProcess;
    private readonly CancellationToken _cancellation;
    private int _attempted;

    internal WitnessedFirstSoundConnection(RecoveryCardStore store, WitnessedFirstSoundBinding binding,
        IFirstSoundConnection platform, PinBoundProcessSession session, ReadOnlySpan<byte> key,
        CancellationToken cancellation = default)
        : this(store, binding, platform, session, () => session.ApprovedPinSetSha256,
            true, key, cancellation)
    {
    }

    internal static WitnessedFirstSoundConnection CreateForSoftwareVerification(RecoveryCardStore store,
        WitnessedFirstSoundBinding binding, IFirstSoundConnection platform,
        IFirstSoundSoftwareSession session, ReadOnlySpan<byte> key,
        CancellationToken cancellation = default)
    {
        if (!store.IsSyntheticTestStore) throw new GateS2Exception("unsafe_synthetic_root");
        return new(store, binding, platform, session, () => session.PinSetSha256, false, key, cancellation);
    }

    private WitnessedFirstSoundConnection(RecoveryCardStore store, WitnessedFirstSoundBinding binding,
        IFirstSoundConnection platform, IFirstSoundProcessSession session, Func<string> readProcessPin,
        bool realProcess, ReadOnlySpan<byte> key, CancellationToken cancellation)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(binding);
        ArgumentNullException.ThrowIfNull(platform);
        RecoveryCard.RequireRunId(binding.RunId);
        RecoveryCard.RequireGitObjectId(binding.SourceCommit);
        RecoveryCard.RequireGitObjectId(binding.SourceTree);
        RecoveryCard.RequireSha(binding.ArtifactManifestSha256);
        RecoveryCard.RequireSha(binding.ApprovalDigest);
        RecoveryCard.RequireSha(binding.ProcessPinSetSha256);
        _store = store;
        _binding = binding;
        _platform = platform;
        _readProcessPin = readProcessPin;
        _realProcess = realProcess;
        _cancellation = cancellation;
        if (realProcess && store.Load(binding.RunId).IsWitnessed)
            throw new GateS2Exception("legacy_process_session_cannot_admit_witnessed_card");
        _audio = new(session, binding.RunId, binding.DeviceInstanceId, binding.PublishedInf, key);
    }

    public L0ApprovalReadiness GetApprovalReadiness() => _platform.GetApprovalReadiness();

    public L0PortExecution ExecuteForward(L0ForwardOperation operation, IL0ExecutionContext? context = null)
    {
        if (operation != L0ForwardOperation.FirstSoundTest)
            return _platform.ExecuteForward(operation, context);
        if (context is null) throw new GateS2Exception("first_sound_fresh_begin_required");
        if (Interlocked.Exchange(ref _attempted, 1) != 0)
            throw new GateS2Exception("first_sound_retry_forbidden");
        RecoveryCard card = context.ReadStartedCard("first_sound_test");
        _binding.RequireCard(card);
        if (context.Binding.RunId != _binding.RunId || _readProcessPin() != _binding.ProcessPinSetSha256)
            throw new GateS2Exception("first_sound_binding_mismatch");
        bool selectorBound = card.IsWitnessed ? card.ConsumeWitnessedRecoveryState(state =>
            state.Payload.ProcessBindingSha256 == _binding.ProcessPinSetSha256 &&
            state.Payload.PlannedSelectors.DeviceInstanceId == _binding.DeviceInstanceId &&
            state.Evidence.TryGetValue("driver_install", out WitnessedStepEvidence? driver) &&
            driver.Driver?.DeviceInstanceId == _binding.DeviceInstanceId &&
            driver.Driver.PublishedInf == _binding.PublishedInf) : card.ConsumePrivateRecoveryState(state =>
            state.Payload.PlannedSelectors.DeviceInstanceId == _binding.DeviceInstanceId &&
            state.Evidence.TryGetValue("driver_install", out PrivateStepEvidenceV1? driver) &&
            driver.Selectors.DeviceInstanceId == _binding.DeviceInstanceId &&
            driver.Selectors.PublishedInf == _binding.PublishedInf && driver.IsDriverExact());
        if (!selectorBound) throw new GateS2Exception("first_sound_selector_mismatch");
        if (card.Payload.ForwardClosed || card.Payload.Steps.Take(5).Any(step => step.State != RecoveryCard.Completed))
            throw new GateS2Exception("first_sound_predecessors_incomplete");
        FirstSoundProcessEvidence result = _audio.RunOnceAsync(_cancellation, observed =>
        {
            PrivateFirstSoundStopV1 stop = PrivateFirstSoundStopV1.From(observed, _binding);
            context.RecordFirstSoundStop(EvidenceRequest(card, "first_sound_test", stop.Digest(), stop: stop));
        }).AsTask().GetAwaiter().GetResult();
        string json = result.PublicResult.GetRawText();
        byte[] bytes = Encoding.UTF8.GetBytes(json);
        try
        {
            PrivateFirstSoundResultV1 observed = new()
            {
                Verdict = result.Passed ? "PASS" : "FAIL", Reason = result.Reason,
                FailedStep = result.FailedStep, ExitCode = result.ProcessExitCode, PublicResultJson = json,
            };
            return new(false, EvidenceRequest(card, "first_sound_test", RecoveryCard.Sha256Hex(bytes), result: observed),
                FirstSoundFailed: !result.Passed, RealOperationsPerformed: _realProcess);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public L0PortExecution ExecuteRecovery(L0RecoveryOperation operation) => _platform.ExecuteRecovery(operation);
    public L0PortExecution ExecuteWitnessedRecovery(L0RecoveryOperation operation, IL0ExecutionContext context)
    {
        if (!context.ReadStartedCard(RecoveryName(operation)).IsWitnessed) return _platform.ExecuteRecovery(operation);
        return _platform is IWitnessedRecoveryConnection witnessed
            ? witnessed.ExecuteWitnessedRecovery(operation, context)
            : throw new GateS2Exception("witnessed_platform_recovery_unavailable");
    }
    private static string RecoveryName(L0RecoveryOperation operation) => operation switch
    {
        L0RecoveryOperation.WvacAudioRestore => "wvac_audio_restore",
        L0RecoveryOperation.DriverUninstall => "driver_uninstall",
        L0RecoveryOperation.CertificateCleanup => "certificate_cleanup",
        L0RecoveryOperation.SecurityRestore => "security_restore",
        L0RecoveryOperation.RebootAfterSecurityRestore => "reboot_after_security_restore",
        L0RecoveryOperation.FinalRestoration => "final_restoration",
        _ => throw new GateS2Exception("l0_not_recovery_operation"),
    };

    public L0PortReconciliation ReconcileForward(L0ForwardOperation operation)
    {
        if (operation != L0ForwardOperation.FirstSoundTest) return _platform.ReconcileForward(operation);
        RecoveryCard card = _store.Load(_binding.RunId);
        _binding.RequireCard(card);
        if (card.Payload.Steps[5].State != RecoveryCard.Started)
            throw new GateS2Exception("first_sound_reconciliation_state_invalid");
        PrivateFirstSoundStopV1? stop = card.ReadFirstSoundStop();
        if (stop is not null && (stop.ProcessPinSetSha256 != _binding.ProcessPinSetSha256 ||
            stop.DeviceInstanceId != _binding.DeviceInstanceId || stop.PublishedInf != _binding.PublishedInf))
            throw new GateS2Exception("first_sound_stop_binding_mismatch");
        // No child call or success inference. Durable exact stop proof closes only the stop
        // obligation; absence stays recovery-only and blocks final restoration/cleanup.
        return new(RecoveryCard.OutcomeUnknown, true, EvidenceRequest(card,
            "first_sound_test", RecoveryCard.Sha256Hex(Encoding.UTF8.GetBytes("first_sound_outcome_unknown"))));
    }

    public L0PortReconciliation ReconcileRecovery(L0RecoveryOperation operation) => _platform.ReconcileRecovery(operation);
    public string CollectFinalRestorationSample() => _platform.CollectFinalRestorationSample();
    public void Dispose() => _audio.Dispose();

    private string EvidenceRequest(RecoveryCard card, string operation, string digest,
        PrivateFirstSoundResultV1? result = null, PrivateFirstSoundStopV1? stop = null)
    {
        if (card.IsWitnessed)
            return WitnessedRecoveryCodec.Request(new WitnessedStepEvidence(
                WitnessedStepEvidence.EvidenceCode, 1, _binding.RunId, _binding.SourceCommit,
                _binding.SourceTree, _binding.ArtifactManifestSha256, _binding.ApprovalDigest,
                operation, digest, null, null, null, null, result, stop, null, null, null, false));
        PrivateStepEvidenceV1 evidence = Evidence(operation, digest);
        evidence.FirstSound = result; evidence.FirstSoundStop = stop;
        return PrivateRecoveryCodec.EncodeRequest(evidence);
    }

    private PrivateStepEvidenceV1 Evidence(string operation, string digest) => new()
    {
        Code = PrivateStepEvidenceV1.EvidenceCode, Version = 1, RunId = _binding.RunId,
        SourceCommit = _binding.SourceCommit, SourceTree = _binding.SourceTree,
        ArtifactManifestSha256 = _binding.ArtifactManifestSha256, ApprovalDigest = _binding.ApprovalDigest,
        Operation = operation, ReadbackSha256 = digest,
        Selectors = new PrivateStepSelectorsV1
        {
            CertificateThumbprint = null, CertificatePublicDerSha256 = null, DeviceInstanceId = null,
            PublishedInf = null, InstalledInfSha256 = null, TargetEndpointIds = null, AudioEndpointId = null,
        },
    };
}
