using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Wvac.ProtectedReceipts;

internal sealed record TrialDefinition(
    int Order,
    string TrialId,
    int StageOrder,
    string Stage,
    string Mode,
    string Case,
    int Seconds,
    int ObserverDurationMilliseconds,
    string VerifyReceiptId,
    string ObserverReceiptId);

internal sealed record MutationSelectorFacts(
    string Sha256,
    string ForwardId,
    bool PartialRealization = false,
    string? CertificatePublicDerSha256 = null,
    string? CertificateThumbprintSha256 = null,
    string? CertificateKeyContainerSha256 = null,
    string? CertificateStoreSetSha256 = null,
    string? CertificateKeyContainerName = null,
    bool CertificateKeyPresent = false,
    bool CertificateMyStorePresent = false,
    bool CertificateRootStorePresent = false,
    bool CertificateTrustedPublisherStorePresent = false,
    string? SignedInfSha256 = null,
    string? SignedSysSha256 = null,
    string? SignedCatSha256 = null,
    string? SignedAssetState = null,
    string? DeviceInstanceId = null,
    string? PublishedInf = null,
    string? InstalledInfSha256 = null);

internal static class TrialMatrix
{
    internal static readonly IReadOnlyList<TrialDefinition> All = Create();

    // This digest is cross-checked by the Node proof-plan contract tests.  It is
    // deliberately a literal so an accidental C#/JavaScript normal-form drift
    // fails both the helper selftest and the repository test suite.
    internal const string CanonicalSha256 = "828c7da9273fca8bbf276c95f7555bd29de85b4ddf127866e80df752f91229b6";

    internal static string Sha256()
    {
        JsonElement element = CanonicalElement();
        return StrictJson.Sha256Hex(StrictJson.Canonicalize(element));
    }

    internal static JsonElement CanonicalElement()
    {
        return StrictJson.ToElement(All.Select(static trial => new Dictionary<string, object?>
        {
            ["order"] = trial.Order,
            ["id"] = trial.TrialId,
            ["stageOrder"] = trial.StageOrder,
            ["stage"] = trial.Stage,
            ["mode"] = trial.Mode,
            ["case"] = trial.Case,
            ["seconds"] = trial.Seconds,
            ["observerDurationMilliseconds"] = trial.ObserverDurationMilliseconds,
            ["verifyReceiptId"] = trial.VerifyReceiptId,
            ["observerReceiptId"] = trial.ObserverReceiptId,
        }).ToArray());
    }

    private static IReadOnlyList<TrialDefinition> Create()
    {
        List<TrialDefinition> values = [];
        (int Order, string Stage, int Seconds, int ObserverDurationMilliseconds)[] stages =
        [
            (1, "short", 10, 60_000),
            (2, "five-minute", 300, 360_000),
            (3, "thirty-minute", 1800, 2_100_000),
        ];
        string[] modes = ["shared", "exclusive"];
        string[] cases = ["a", "b", "simultaneous"];
        int order = 1;
        foreach ((int stageOrder, string stage, int seconds, int observerDurationMilliseconds) in stages)
        {
            foreach (string mode in modes)
            {
                foreach (string trialCase in cases)
                {
                    string id = $"{stage}-{mode}-{trialCase}";
                    values.Add(new TrialDefinition(
                        order,
                        id,
                        stageOrder,
                        stage,
                        mode,
                        trialCase,
                        seconds,
                        observerDurationMilliseconds,
                        $"verify-{id}",
                        $"observer-{id}"));
                    order++;
                }
            }
        }

        return values.AsReadOnly();
    }
}

internal enum ForwardPhase
{
    CertificateStarted,
    CertificateCompleted,
    SignedAssetsStarted,
    SignedAssetsCompleted,
    SignedAssetsReceipt,
    PreSecurityReadback,
    BitLockerStarted,
    BitLockerCompleted,
    BitLockerSuspendedReadback,
    SecureBootStarted,
    SecureBootCompleted,
    SecureBootOffReadback,
    TestSigningStarted,
    TestSigningCompleted,
    TestSigningOnReadback,
    InstallWindowStart,
    DeviceStarted,
    DeviceCompleted,
    PackageStarted,
    PackageCompleted,
    InstallSelector,
    ProbeOne,
    ProbeTwo,
    InstallWindowComplete,
    Trials,
    Rollback,
}

internal sealed class JournalState
{
    private const long RetainedPcmLimitBytes = 33_554_432;
    private const long ConfiguredCaseRetainedPcmUpperBoundBytes = 17_643_136;
    private const long ConfiguredQueueMetadataUpperBoundBytes = 393_216;
    private const long ConfiguredCaseRetainedUpperBoundBytes = 18_036_352;
    private const string ToneLookupSha256 =
        "0439E4856216D524A1D2365994AE38B7304B506098E9ED5DBB784FF0A22F23E2";

    private static readonly string[] AudioCaseFieldNames =
    [
        "test_case",
        "mode",
        "seconds",
        "requested_seconds",
        "streaming",
        "signal_profile",
        "isolation_model",
        "isolation_model_exclusions",
        "opposite_coefficient_semantics",
        "tone_sample_rate_hz",
        "tone_block_frames",
        "tone_cable_a_bin",
        "tone_cable_b_bin",
        "tone_amplitude",
        "tone_lookup_sha256",
        "tone_lookup_hash_valid",
        "tone_gain_1_005_headroom_valid",
        "tone_design_valid",
        "tone_gram_condition_number",
        "tone_maximum_design_coherence",
        "tone_assumed_conversion_error_per_sample",
        "tone_source_coefficient_relative_bias_upper_bound",
        "tone_assumed_maximum_residual",
        "tone_assumed_residual_rms",
        "tone_residual_projection_maximum_amplification",
        "system_monotonic_clock",
        "unbiased_clock",
        "system_monotonic_elapsed_seconds",
        "unbiased_elapsed_seconds",
        "expected_frames",
        "processed_frames",
        "playback_complete",
        "cable_a_playback_payload_frames_supplied",
        "cable_b_playback_payload_frames_supplied",
        "cable_a_capture_processed_frames",
        "cable_b_capture_processed_frames",
        "expected_opposite_block_count",
        "cable_a_opposite_blocks_evaluated",
        "cable_b_opposite_blocks_evaluated",
        "cable_a_tone_valid_blocks",
        "cable_b_tone_valid_blocks",
        "cable_a_tone_model_valid",
        "cable_b_tone_model_valid",
        "cable_a_tone_conversion_vector_upper_bound",
        "cable_b_tone_conversion_vector_upper_bound",
        "cable_a_tone_maximum_observed_frobenius_norm",
        "cable_b_tone_maximum_observed_frobenius_norm",
        "cable_a_tone_maximum_upper_frobenius_norm",
        "cable_b_tone_maximum_upper_frobenius_norm",
        "cable_a_tone_maximum_observed_residual",
        "cable_b_tone_maximum_observed_residual",
        "cable_a_tone_maximum_residual_rms",
        "cable_b_tone_maximum_residual_rms",
        "cable_a_tone_clipping_detected",
        "cable_b_tone_clipping_detected",
        "cable_a_tone_block_length_mismatch",
        "cable_b_tone_block_length_mismatch",
        "cable_a_tone_nonfinite_detected",
        "cable_b_tone_nonfinite_detected",
        "window_count",
        "expected_window_count",
        "duration_requirement_met",
        "sleep_gap_detected",
        "bounded_peak_retained_pcm_bytes",
        "configured_case_retained_pcm_upper_bound_bytes",
        "configured_queue_metadata_upper_bound_bytes",
        "configured_case_retained_upper_bound_bytes",
        "retained_pcm_limit_bytes",
        "capture_complete",
        "integrity_pass",
        "isolation_pass",
        "cable_a",
        "cable_b",
        "cable_a_opposite_coefficient",
        "cable_b_opposite_coefficient",
        "cable_a_maximum_window_opposite_coefficient",
        "cable_b_maximum_window_opposite_coefficient",
        "cable_a_minimum_window_lag_frames",
        "cable_a_maximum_window_lag_frames",
        "cable_b_minimum_window_lag_frames",
        "cable_b_maximum_window_lag_frames",
        "cable_a_guard_silence",
        "cable_b_guard_silence",
        "cable_a_tail_dynamics",
        "cable_b_tail_dynamics",
        "silent_cable_a_peak",
        "silent_cable_a_rms_dbfs",
        "silent_cable_b_peak",
        "silent_cable_b_rms_dbfs",
    ];

    private static readonly string[] RollbackOrder =
    [
        "remove-root-device",
        "delete-driver-package",
        "remove-test-certificate",
        "remove-signed-assets",
        "restore-testsigning",
        "enable-secure-boot",
        "resume-bitlocker",
    ];

    private readonly HashSet<string> _activeMutations = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _mutationSelectorSha256 = new(StringComparer.Ordinal);
    private readonly Dictionary<string, MutationSelectorFacts> _mutationSelectors = new(StringComparer.Ordinal);
    private readonly Dictionary<string, JsonElement> _exactMutationSelectors = new(StringComparer.Ordinal);
    private readonly HashSet<string> _rollbackAttempted = new(StringComparer.Ordinal);
    private readonly HashSet<string> _observerRunHashes = new(StringComparer.Ordinal);
    private readonly HashSet<string> _allPrivateReceiptHashes = new(StringComparer.Ordinal);
    private readonly List<string> _verifyReceiptHashes = [];
    private readonly List<string> _observerReceiptHashes = [];
    private string? _probeAttestationHmac;
    private string? _probeInventorySha256;
    private string? _probeCountsSha256;
    private string? _selectorSha256;
    private string? _commonProofBindingSha256;
    private string? _currentObserverRunSha256;
    private string? _currentObserverRunSetId;
    private string? _currentReadyReceiptSha256;
    private string? _currentVerifyReceiptSha256;
    private readonly List<string> _requiredSecurityReadbacks = [];
    private readonly List<string> _requiredSecurityForwards = [];
    private readonly List<string> _pendingRollbackInverses = [];
    private string? _lastSecurityBootIdentitySha256;
    private string? _securityBitLockerVolumeIdentitySha256;
    private string? _lastSecurityPhase;
    private string? _testSigningOnReadbackSha256;
    private string? _installObserverRunSetId;
    private string? _installReadyReceiptSha256;
    private bool _installWindowStarted;
    private bool _installWindowCompleted;
    private bool _rollbackEvidenceFailed;

    internal JournalState(StoredManifest manifest, string manifestSha256)
    {
        Manifest = manifest;
        ManifestSha256 = manifestSha256;
    }

    internal StoredManifest Manifest { get; }

    internal string ManifestSha256 { get; }

    internal ForwardPhase Phase { get; private set; } = ForwardPhase.CertificateStarted;

    internal bool Aborted { get; private set; }

    internal bool FailureRecorded { get; private set; }

    internal bool FinalRestorationRecorded { get; private set; }

    internal bool ReceiptIndexRecorded { get; private set; }

    internal bool Sealed { get; private set; }

    internal bool SealPassed { get; private set; }

    internal int TrialIndex { get; private set; }

    internal int TrialStep { get; private set; }

    internal string? EndpointSelectorSha256 => _selectorSha256;

    internal string? RequiredSecurityReadback => _requiredSecurityReadbacks.FirstOrDefault();

    internal string? PendingRollbackInverse => _pendingRollbackInverses.FirstOrDefault();

    internal IReadOnlyList<string> RequiredSecurityReadbacks =>
        Array.AsReadOnly(_requiredSecurityReadbacks.ToArray());

    internal IReadOnlyList<string> PendingRollbackAttempts =>
        Array.AsReadOnly(_pendingRollbackInverses.ToArray());

    internal bool InstallWindowStarted => _installWindowStarted;

    internal bool InstallWindowCompleted => _installWindowCompleted;

    internal string? TestSigningOnReadbackSha256 => _testSigningOnReadbackSha256;

    internal string? InstallObserverRunSetId => _installObserverRunSetId;

    internal IReadOnlyList<string> ActiveMutationIds => Array.AsReadOnly(
        ContractConstants.MutationPairs
            .Select(static pair => pair.Forward)
            .Where(_activeMutations.Contains)
            .ToArray());

    internal IReadOnlyList<string> FixedRollbackInverseOrder => Array.AsReadOnly(RollbackOrder.ToArray());

    internal ExactBitLockerForwardBinding ReadExactBitLockerForwardBinding()
    {
        bool beforeStart = Phase == ForwardPhase.BitLockerStarted &&
            !_activeMutations.Contains("suspend-bitlocker");
        bool afterStart = Phase == ForwardPhase.BitLockerCompleted &&
            _activeMutations.Contains("suspend-bitlocker") &&
            !_exactMutationSelectors.ContainsKey("suspend-bitlocker");
        string baselineProtection = Manifest.SecurityBaseline
            .GetProperty("bitLockerProtection").GetString() ?? string.Empty;
        if ((!beforeStart && !afterStart) ||
            _lastSecurityPhase != "pre-security" ||
            _securityBitLockerVolumeIdentitySha256 is null ||
            baselineProtection != "On")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return new ExactBitLockerForwardBinding(
            Manifest.RunId,
            ManifestSha256,
            Manifest.TargetScopeSha256,
            BindingDigests.SourceAndPackage(Manifest),
            Manifest.BaselineSha256,
            _securityBitLockerVolumeIdentitySha256,
            baselineProtection,
            Manifest.SecurityBaseline.Clone());
    }

    internal ExactTestSigningForwardBinding ReadExactTestSigningForwardBinding()
    {
        bool beforeStart = Phase == ForwardPhase.TestSigningStarted &&
            !_activeMutations.Contains("enable-testsigning");
        bool afterStart = Phase == ForwardPhase.TestSigningCompleted &&
            _activeMutations.Contains("enable-testsigning") &&
            !_exactMutationSelectors.ContainsKey("enable-testsigning");
        if ((!beforeStart && !afterStart) ||
            _lastSecurityPhase != "secure-boot-off" ||
            _securityBitLockerVolumeIdentitySha256 is null ||
            _lastSecurityBootIdentitySha256 is null)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        JsonElement baselinePresent = Manifest.SecurityBaseline.GetProperty(
            "bcdTestSigningElementPresent");
        JsonElement baselineValue = Manifest.SecurityBaseline.GetProperty(
            "bcdTestSigningValue");
        bool elementPresent = baselinePresent.GetBoolean();
        bool? elementValue = baselineValue.ValueKind == JsonValueKind.Null
            ? null
            : baselineValue.GetBoolean();
        return new ExactTestSigningForwardBinding(
            Manifest.RunId,
            ManifestSha256,
            Manifest.TargetScopeSha256,
            BindingDigests.SourceAndPackage(Manifest),
            Manifest.BaselineSha256,
            _securityBitLockerVolumeIdentitySha256,
            _lastSecurityBootIdentitySha256,
            elementPresent,
            elementValue,
            Manifest.SecurityBaseline.Clone());
    }

    internal IReadOnlyList<string> PendingRollbackInverseOrder => Array.AsReadOnly(
        RollbackOrder
            .Where(inverse =>
            {
                string forward = ContractConstants.MutationPairs.Single(pair => pair.Inverse == inverse).Forward;
                return _activeMutations.Contains(forward) && !_rollbackAttempted.Contains(inverse);
            })
            .ToArray());

    internal IReadOnlyList<RecoveryMutationSnapshot> RecoveryMutations => Array.AsReadOnly(
        ContractConstants.MutationPairs
            .Select(pair => new RecoveryMutationSnapshot(
                pair.Forward,
                pair.Inverse,
                _activeMutations.Contains(pair.Forward),
                _mutationSelectorSha256.ContainsKey(pair.Forward),
                _mutationSelectorSha256.GetValueOrDefault(pair.Forward),
                _rollbackAttempted.Contains(pair.Inverse),
                _pendingRollbackInverses.Contains(pair.Inverse, StringComparer.Ordinal)))
            .ToArray());

    internal JsonElement ReadExactActiveRollbackSelector(string forwardId)
    {
        if (!ContractConstants.MutationPairs.Any(pair => pair.Forward == forwardId) ||
            !_activeMutations.Contains(forwardId) ||
            !_exactMutationSelectors.TryGetValue(forwardId, out JsonElement selector))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return selector.Clone();
    }

    internal bool TryReadExactMutationSelector(string forwardId, out JsonElement selector)
    {
        if (_exactMutationSelectors.TryGetValue(forwardId, out JsonElement stored))
        {
            selector = stored.Clone();
            return true;
        }

        selector = default;
        return false;
    }

    internal MutationSelectorFacts ReadMutationSelectorFacts(string forwardId)
    {
        if (!_mutationSelectors.TryGetValue(forwardId, out MutationSelectorFacts? facts))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        return facts;
    }

    internal string CommonProofBindingSha256 =>
        _commonProofBindingSha256 ?? throw new ReceiptException(Reason.TransitionRejected);

    internal RecoverySnapshot ToRecoverySnapshot() => new(
        Manifest.RunId,
        Phase.ToString(),
        ForwardAllowed,
        RestorationRequired,
        Aborted,
        FailureRecorded,
        FinalRestorationRecorded,
        ReceiptIndexRecorded,
        Sealed,
        SealPassed,
        TrialIndex,
        TrialStep,
        DigestKeyAssetPresent: false,
        DigestKeyAssetState: "absent",
        EndpointSelectorAssetPresent: false,
        EndpointSelectorAssetSha256: null,
        JournalEndpointSelectorSha256: EndpointSelectorSha256,
        SignedPackageAssetState: "absent",
        RequiredSecurityReadback,
        PendingRollbackInverse,
        RequiredSecurityReadbacks,
        PendingRollbackAttempts,
        InstallWindowStarted,
        InstallWindowCompleted,
        Manifest.ApprovedPinSetSha256,
        Manifest.ProofPlanSha256,
        Manifest.PreflightEvidenceSha256,
        Manifest.BaselineSha256,
        Manifest.InitialResidueSha256,
        ActiveMutationIds,
        FixedRollbackInverseOrder,
        PendingRollbackInverseOrder,
        RecoveryMutations,
        TestSigningOnReadbackSha256,
        InstallObserverRunSetId);

    internal bool RestorationRequired =>
        !Sealed &&
        !FinalRestorationRecorded &&
        (_activeMutations.Count > 0 || Aborted || FailureRecorded || Phase == ForwardPhase.Rollback);

    internal bool ForwardAllowed =>
        !Sealed && !Aborted && !FailureRecorded && Phase != ForwardPhase.Rollback;

    internal string PublicState
    {
        get
        {
            if (Sealed)
            {
                return SealPassed ? "sealed_pass" : "sealed_abort";
            }

            if (FinalRestorationRecorded)
            {
                return "restored";
            }

            if (Aborted || FailureRecorded)
            {
                return "abort_required";
            }

            if (Phase == ForwardPhase.Rollback || _activeMutations.Count > 0)
            {
                return "active";
            }

            return "active";
        }
    }

    internal void Apply(string kind, JsonElement payload)
    {
        if (Sealed)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        if (kind == "abort")
        {
            ApplyAbort(payload);
            return;
        }

        if (kind == "rollback-attempt")
        {
            ApplyRollbackAttempt(payload);
            return;
        }

        if (kind == "rollback-result")
        {
            ApplyRollbackResult(payload);
            return;
        }

        if (kind == "rollback-unavailable")
        {
            ApplyRollbackUnavailable(payload);
            return;
        }

        if (_requiredSecurityReadbacks.Count != 0)
        {
            ApplyRequiredRollbackReadback(kind, payload);
            return;
        }

        if (_pendingRollbackInverses.Count != 0)
        {
            ApplyPendingRollbackReconciliation(kind, payload);
            return;
        }

        if (Phase == ForwardPhase.Rollback)
        {
            if (kind == "final-restoration")
            {
                ApplyFinalRestoration(payload);
                return;
            }

            if (kind == "receipt-index")
            {
                ApplyReceiptIndex(payload);
                return;
            }

            throw new ReceiptException(Reason.TransitionRejected);
        }

        if (!ForwardAllowed)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        switch (Phase)
        {
            case ForwardPhase.CertificateStarted:
                ApplyMutation(kind, payload, "create-test-certificate", "remove-test-certificate", ForwardPhase.CertificateCompleted, started: true);
                break;
            case ForwardPhase.CertificateCompleted:
                ApplyMutation(kind, payload, "create-test-certificate", "remove-test-certificate", ForwardPhase.SignedAssetsStarted, started: false);
                break;
            case ForwardPhase.SignedAssetsStarted:
                ApplyMutation(kind, payload, "create-signed-assets", "remove-signed-assets", ForwardPhase.SignedAssetsCompleted, started: true);
                break;
            case ForwardPhase.SignedAssetsCompleted:
                ApplyMutation(kind, payload, "create-signed-assets", "remove-signed-assets", ForwardPhase.SignedAssetsReceipt, started: false);
                break;
            case ForwardPhase.SignedAssetsReceipt:
                ApplySignedAssets(kind, payload);
                break;
            case ForwardPhase.PreSecurityReadback:
                ApplySecurity(kind, payload, "pre-security", ForwardPhase.BitLockerStarted);
                break;
            case ForwardPhase.BitLockerStarted:
                ApplyMutation(kind, payload, "suspend-bitlocker", "resume-bitlocker", ForwardPhase.BitLockerCompleted, started: true);
                break;
            case ForwardPhase.BitLockerCompleted:
                ApplyMutation(kind, payload, "suspend-bitlocker", "resume-bitlocker", ForwardPhase.BitLockerSuspendedReadback, started: false);
                break;
            case ForwardPhase.BitLockerSuspendedReadback:
                ApplySecurity(kind, payload, "bitlocker-suspended", ForwardPhase.SecureBootStarted);
                break;
            case ForwardPhase.SecureBootStarted:
                ApplyMutation(kind, payload, "disable-secure-boot", "enable-secure-boot", ForwardPhase.SecureBootCompleted, started: true);
                break;
            case ForwardPhase.SecureBootCompleted:
                ApplyMutation(kind, payload, "disable-secure-boot", "enable-secure-boot", ForwardPhase.SecureBootOffReadback, started: false);
                break;
            case ForwardPhase.SecureBootOffReadback:
                ApplySecurity(kind, payload, "secure-boot-off", ForwardPhase.TestSigningStarted);
                break;
            case ForwardPhase.TestSigningStarted:
                ApplyMutation(kind, payload, "enable-testsigning", "restore-testsigning", ForwardPhase.TestSigningCompleted, started: true);
                break;
            case ForwardPhase.TestSigningCompleted:
                ApplyMutation(kind, payload, "enable-testsigning", "restore-testsigning", ForwardPhase.TestSigningOnReadback, started: false);
                break;
            case ForwardPhase.TestSigningOnReadback:
                ApplySecurity(kind, payload, "testsigning-on", ForwardPhase.InstallWindowStart);
                break;
            case ForwardPhase.InstallWindowStart:
                ApplyInstallWindowStart(kind, payload);
                break;
            case ForwardPhase.DeviceStarted:
                ApplyMutation(kind, payload, "create-root-device", "remove-root-device", ForwardPhase.DeviceCompleted, started: true);
                break;
            case ForwardPhase.DeviceCompleted:
                ApplyMutation(kind, payload, "create-root-device", "remove-root-device", ForwardPhase.PackageStarted, started: false);
                break;
            case ForwardPhase.PackageStarted:
                ApplyMutation(kind, payload, "install-driver-package", "delete-driver-package", ForwardPhase.PackageCompleted, started: true);
                break;
            case ForwardPhase.PackageCompleted:
                ApplyMutation(kind, payload, "install-driver-package", "delete-driver-package", ForwardPhase.InstallSelector, started: false);
                break;
            case ForwardPhase.InstallSelector:
                ApplyInstallSelector(kind, payload);
                break;
            case ForwardPhase.ProbeOne:
                ApplyProbe(kind, payload, 1, ForwardPhase.ProbeTwo);
                break;
            case ForwardPhase.ProbeTwo:
                ApplyProbe(kind, payload, 2, ForwardPhase.InstallWindowComplete);
                break;
            case ForwardPhase.InstallWindowComplete:
                ApplyInstallWindowComplete(kind, payload);
                break;
            case ForwardPhase.Trials:
                ApplyTrial(kind, payload);
                break;
            default:
                throw new ReceiptException(Reason.TransitionRejected);
        }
    }

    internal void ApplyInitial(JsonElement payload)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            payload,
            "manifestSha256",
            "approvedPinSetSha256",
            "proofPlanSha256",
            "preflightEvidenceSha256",
            "preflightEvidence",
            "baselineSha256",
            "initialResidueSha256");
        if (ManifestInput.RequireSha256(value["manifestSha256"]) != ManifestSha256 ||
            ManifestInput.RequireSha256(value["approvedPinSetSha256"]) != Manifest.ApprovedPinSetSha256 ||
            ManifestInput.RequireSha256(value["proofPlanSha256"]) != Manifest.ProofPlanSha256 ||
            ManifestInput.RequireSha256(value["preflightEvidenceSha256"]) != Manifest.PreflightEvidenceSha256 ||
            ManifestInput.RequireSha256(value["baselineSha256"]) != Manifest.BaselineSha256 ||
            ManifestInput.RequireSha256(value["initialResidueSha256"]) != Manifest.InitialResidueSha256 ||
            !CanonicalElementsEqual(value["preflightEvidence"], Manifest.PreflightEvidence))
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
    }

    internal JsonElement CreateSealPayload()
    {
        if (Sealed || !FinalRestorationRecorded || _activeMutations.Count != 0 ||
            _requiredSecurityReadbacks.Count != 0 || _pendingRollbackInverses.Count != 0 ||
            (!_installWindowCompleted && !Aborted && !FailureRecorded))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        bool pass = !Aborted && !FailureRecorded && _installWindowStarted &&
                    _installWindowCompleted && TrialIndex == TrialMatrix.All.Count && ReceiptIndexRecorded;
        if (!pass && ReceiptIndexRecorded && TrialIndex != TrialMatrix.All.Count)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["outcome"] = pass ? "pass" : "abort",
        });
    }

    internal JsonElement CreateReceiptIndexPayload()
    {
        if (!FinalRestorationRecorded || ReceiptIndexRecorded ||
            TrialIndex != TrialMatrix.All.Count || TrialStep != 0 ||
            _verifyReceiptHashes.Count != TrialMatrix.All.Count ||
            _observerReceiptHashes.Count != TrialMatrix.All.Count)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        List<Dictionary<string, object?>> entries = [];
        for (int index = 0; index < TrialMatrix.All.Count; index++)
        {
            entries.Add(new Dictionary<string, object?>
            {
                ["trialId"] = TrialMatrix.All[index].TrialId,
                ["verifyReceiptSha256"] = _verifyReceiptHashes[index],
                ["observerReceiptSha256"] = _observerReceiptHashes[index],
            });
        }

        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["commonBindingSha256"] = CommonProofBindingSha256,
            ["entries"] = entries,
        });
    }

    internal JsonElement CreateTrialObserverReadyPayload(
        TrialObserverReadyEvidenceV2 evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        TrialDefinition trial = RequireCurrentTrial(expectedStep: 0);
        if (!ContractPatterns.IsUuidV4(evidence.ObserverRunSetId))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        JsonElement receipt = CreateObserverReadyReceipt(
            trial,
            evidence.ObserverRunSetId,
            evidence.ReadyPublic);
        return CreateTrialPayload(trial, new Dictionary<string, object?>
        {
            ["observerRunSha256"] = HashUtf8(evidence.ObserverRunSetId),
            ["readyReceiptSha256"] = CanonicalObjectSha256(receipt),
            ["readyReceipt"] = receipt,
            ["commonBindingSha256"] = CommonProofBindingSha256,
            ["ready"] = true,
            ["pass"] = true,
        });
    }

    internal JsonElement CreateTrialVerifyPayload(TrialVerifyEvidenceV2 evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        TrialDefinition trial = RequireCurrentTrial(expectedStep: 1);
        Dictionary<string, JsonElement> result = StrictJson.RequireObject(
            evidence.PublicResult,
            "status",
            "defaults_unchanged",
            "details");
        Dictionary<string, JsonElement> details = StrictJson.RequireObject(
            result["details"],
            "endpoint_attestation",
            "audio");
        Dictionary<string, JsonElement> attestation = StrictJson.RequireObject(
            details["endpoint_attestation"],
            "schema",
            "attested",
            "root_contract_matched",
            "target_endpoint_count",
            "active_target_endpoint_count",
            "container_binding_matched",
            "runtime_topology_contract_matched",
            "policy_format_volume_matched",
            "identity_stable",
            "evidence_hmac_sha256",
            "failure_reason");
        string status = StrictJson.RequireString(result["status"], 64);
        string attestationSha256 = RequireWireSha256(
            attestation["evidence_hmac_sha256"]);
        int exitCode = evidence.ProcessExitCode;
        if (exitCode is < 0 or > 255)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        bool pass = status == "verify_pass" && exitCode == 0;
        JsonElement receipt = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.VerifyReceiptSchema,
            ["binding"] = CreateTrialBinding(),
            ["trial"] = CreateReceiptTrial(trial),
            ["publicResult"] = evidence.PublicResult,
            ["processExitCode"] = exitCode,
            ["status"] = status,
            ["attestationHmacSha256"] = attestationSha256,
        });
        return CreateTrialPayload(trial, new Dictionary<string, object?>
        {
            ["verifyReceiptSha256"] = CanonicalObjectSha256(receipt),
            ["verifyReceipt"] = receipt,
            ["attestationHmacSha256"] = attestationSha256,
            ["commonBindingSha256"] = CommonProofBindingSha256,
            ["status"] = status,
            ["exitCode"] = exitCode,
            ["pass"] = pass,
        });
    }

    internal JsonElement CreateTrialObserverCompletePayload(
        TrialObserverCompleteEvidenceV2 evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        TrialDefinition trial = RequireCurrentTrial(expectedStep: 2);
        if (!ContractPatterns.IsUuidV4(evidence.ObserverRunSetId))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        Dictionary<string, JsonElement> final = StrictJson.RequireObject(
            evidence.FinalPublic,
            "schemaVersion",
            "kind",
            "decision",
            "exitCode",
            "scope",
            "collector",
            "summary",
            "checks",
            "limitations");
        string status = StrictJson.RequireString(final["decision"], 16);
        int exitCode = evidence.ProcessExitCode;
        if (exitCode is < 0 or > 255)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        bool pass = status == "PASS" && exitCode == 0;
        JsonElement readyReceipt = CreateObserverReadyReceipt(
            trial,
            evidence.ObserverRunSetId,
            evidence.ReadyPublic);
        JsonElement receipt = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.ObserverReceiptSchema,
            ["binding"] = CreateTrialBinding(),
            ["trial"] = CreateReceiptTrial(trial),
            ["observerRunSetId"] = evidence.ObserverRunSetId,
            ["observerRunSha256"] = HashUtf8(evidence.ObserverRunSetId),
            ["readyReceiptSha256"] = CanonicalObjectSha256(readyReceipt),
            ["publicReady"] = evidence.ReadyPublic,
            ["publicSummary"] = evidence.FinalPublic,
            ["processExitCode"] = exitCode,
            ["status"] = status,
        });
        return CreateTrialPayload(trial, new Dictionary<string, object?>
        {
            ["observerRunSha256"] = HashUtf8(evidence.ObserverRunSetId),
            ["observerReceiptSha256"] = CanonicalObjectSha256(receipt),
            ["observerReceipt"] = receipt,
            ["commonBindingSha256"] = CommonProofBindingSha256,
            ["status"] = status,
            ["exitCode"] = exitCode,
            ["pass"] = pass,
        });
    }

    private TrialDefinition RequireCurrentTrial(int expectedStep)
    {
        if (Phase != ForwardPhase.Trials || !ForwardAllowed ||
            TrialStep != expectedStep || TrialIndex < 0 ||
            TrialIndex >= TrialMatrix.All.Count || _selectorSha256 is null ||
            _probeAttestationHmac is null || _probeInventorySha256 is null ||
            _probeCountsSha256 is null)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        return TrialMatrix.All[TrialIndex];
    }

    private JsonElement CreateObserverReadyReceipt(
        TrialDefinition trial,
        string observerRunSetId,
        JsonElement readyPublic) => StrictJson.ToElement(
        new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.ObserverReadyReceiptSchema,
            ["binding"] = CreateTrialBinding(),
            ["trial"] = CreateReceiptTrial(trial),
            ["observerRunSetId"] = observerRunSetId,
            ["observerRunSha256"] = HashUtf8(observerRunSetId),
            ["publicReady"] = readyPublic,
            ["ready"] = true,
        });

    private Dictionary<string, object?> CreateTrialBinding() => new()
    {
        ["schema"] = ContractConstants.ReceiptBindingSchema,
        ["runId"] = Manifest.RunId,
        ["manifestSha256"] = ManifestSha256,
        ["sourceCommit"] = Manifest.SourceCommit,
        ["sourceTree"] = Manifest.SourceTree,
        ["sourceClean"] = true,
        ["packageSha256"] = Manifest.PackageSha256,
        ["toolPins"] = Manifest.ToolPins,
        ["baselineSha256"] = Manifest.BaselineSha256,
        ["initialResidueSha256"] = Manifest.InitialResidueSha256,
        ["selectorSha256"] = _selectorSha256,
        ["postInstallAttestationHmacSha256"] = _probeAttestationHmac,
        ["postInstallAudioInventorySha256"] = _probeInventorySha256,
        ["postInstallCountVectorSha256"] = _probeCountsSha256,
        ["commonBindingSha256"] = CommonProofBindingSha256,
    };

    private static Dictionary<string, object?> CreateReceiptTrial(
        TrialDefinition trial) => new()
    {
        ["order"] = trial.Order,
        ["id"] = trial.TrialId,
        ["stageOrder"] = trial.StageOrder,
        ["stage"] = trial.Stage,
        ["mode"] = trial.Mode,
        ["case"] = trial.Case,
        ["seconds"] = trial.Seconds,
        ["observerDurationMilliseconds"] = trial.ObserverDurationMilliseconds,
        ["verifyReceiptId"] = trial.VerifyReceiptId,
        ["observerReceiptId"] = trial.ObserverReceiptId,
    };

    private static JsonElement CreateTrialPayload(
        TrialDefinition trial,
        Dictionary<string, object?> additional)
    {
        Dictionary<string, object?> value = new(StringComparer.Ordinal)
        {
            ["trialId"] = trial.TrialId,
            ["order"] = trial.Order,
            ["stageOrder"] = trial.StageOrder,
            ["stage"] = trial.Stage,
            ["mode"] = trial.Mode,
            ["case"] = trial.Case,
            ["seconds"] = trial.Seconds,
            ["observerDurationMilliseconds"] = trial.ObserverDurationMilliseconds,
            ["verifyReceiptId"] = trial.VerifyReceiptId,
            ["observerReceiptId"] = trial.ObserverReceiptId,
        };
        foreach ((string key, object? child) in additional)
        {
            value.Add(key, child);
        }
        return StrictJson.ToElement(value);
    }

    internal void ApplySeal(JsonElement payload)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(payload, "outcome");
        string outcome = StrictJson.RequireString(value["outcome"], 8);
        bool expectedPass = !Aborted && !FailureRecorded && _installWindowStarted &&
                            _installWindowCompleted && TrialIndex == TrialMatrix.All.Count && ReceiptIndexRecorded;
        if (outcome != (expectedPass ? "pass" : "abort") ||
            !FinalRestorationRecorded ||
            _activeMutations.Count != 0 ||
            _requiredSecurityReadbacks.Count != 0 ||
            _pendingRollbackInverses.Count != 0)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }

        Sealed = true;
        SealPassed = expectedPass;
    }

    private void ApplyMutation(
        string kind,
        JsonElement payload,
        string forward,
        string inverse,
        ForwardPhase next,
        bool started)
    {
        string expectedKind = started ? "mutation-started" : "mutation-complete";
        if (kind != expectedKind)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> value = started
            ? StrictJson.RequireObject(
                payload,
                "forwardId",
                "inverseId",
                "evidenceSha256",
                "pass")
            : StrictJson.RequireObject(
                payload,
                "forwardId",
                "inverseId",
                "selectorSha256",
                "selector",
                "evidenceSha256",
                "pass");
        RequireExactMutation(value, forward, inverse);
        _ = ManifestInput.RequireSha256(value["evidenceSha256"]);
        bool pass = StrictJson.RequireBoolean(value["pass"]);
        if (started)
        {
            if (!pass || !_activeMutations.Add(forward))
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }
        }
        else
        {
            if (!_activeMutations.Contains(forward))
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }

            string selectorSha256 = RequireCanonicalObjectSha256(
                value,
                "selectorSha256",
                "selector");
            MutationSelectorFacts selector = ValidateMutationSelector(
                value["selector"],
                selectorSha256,
                forward,
                inverse,
                pass);
            if (_mutationSelectorSha256.ContainsKey(forward) ||
                _mutationSelectors.ContainsKey(forward) ||
                _exactMutationSelectors.ContainsKey(forward))
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }

            _mutationSelectorSha256.Add(forward, selectorSha256);
            _mutationSelectors.Add(forward, selector);
            _exactMutationSelectors.Add(forward, value["selector"].Clone());
        }

        if (!pass)
        {
            FailureRecorded = true;
            Phase = ForwardPhase.Rollback;
            return;
        }

        Phase = next;
    }

    private void ApplySignedAssets(string kind, JsonElement payload)
    {
        if (kind != "signed-assets")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            payload,
            "canonicalPackageBindingSha256",
            "signedInfSha256",
            "signedSysSha256",
            "signedCatSha256",
            "certificatePublicDerSha256",
            "certificateThumbprintSha256",
            "certificateKeyContainerSha256",
            "certificateStoreSetSha256",
            "dpapiEnvelopeSha256",
            "pass");
        string expectedPackageBinding = BindingDigests.Package(Manifest);
        if (ManifestInput.RequireSha256(value["canonicalPackageBindingSha256"]) != expectedPackageBinding)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        string signedInf = ManifestInput.RequireSha256(value["signedInfSha256"]);
        string signedSys = ManifestInput.RequireSha256(value["signedSysSha256"]);
        string signedCat = ManifestInput.RequireSha256(value["signedCatSha256"]);
        string certificatePublicDer = ManifestInput.RequireSha256(value["certificatePublicDerSha256"]);
        string certificateThumbprint = ManifestInput.RequireSha256(value["certificateThumbprintSha256"]);
        string certificateKeyContainer = ManifestInput.RequireSha256(value["certificateKeyContainerSha256"]);
        string certificateStoreSet = ManifestInput.RequireSha256(value["certificateStoreSetSha256"]);
        _ = ManifestInput.RequireSha256(value["dpapiEnvelopeSha256"]);
        if (!_mutationSelectors.TryGetValue("create-test-certificate", out MutationSelectorFacts? certificate) ||
            !_mutationSelectors.TryGetValue("create-signed-assets", out MutationSelectorFacts? assets) ||
            certificate.CertificatePublicDerSha256 != certificatePublicDer ||
            certificate.CertificateThumbprintSha256 != certificateThumbprint ||
            certificate.CertificateKeyContainerSha256 != certificateKeyContainer ||
            certificate.CertificateStoreSetSha256 != certificateStoreSet ||
            assets.SignedInfSha256 != signedInf ||
            assets.SignedSysSha256 != signedSys ||
            assets.SignedCatSha256 != signedCat)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        if (!StrictJson.RequireBoolean(value["pass"]))
        {
            FailureRecorded = true;
            return;
        }

        Phase = ForwardPhase.PreSecurityReadback;
    }

    private void ApplySecurity(string kind, JsonElement payload, string expectedPhase, ForwardPhase next)
    {
        if (kind != "security-readback")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        SecurityReadbackValidation validation;
        try
        {
            validation = ManifestV2.ValidateSecurityReadback(
                payload,
                expectedPhase,
                Manifest.SecurityBaseline,
                Manifest.ApprovedPinSetSha256);
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        if (!validation.Passed ||
            !SecurityVolumeIdentityMatches(validation.BitLockerVolumeIdentitySha256) ||
            !SecurityBootTransitionMatches(expectedPhase, validation.BootIdentitySha256))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        _lastSecurityBootIdentitySha256 = validation.BootIdentitySha256;
        _securityBitLockerVolumeIdentitySha256 =
            validation.BitLockerVolumeIdentitySha256;
        _lastSecurityPhase = expectedPhase;

        if (expectedPhase == "testsigning-on")
        {
            _testSigningOnReadbackSha256 = CanonicalObjectSha256(payload);
        }

        Phase = next;
    }

    internal SecureBootDisableReconciliationStatus
        ClassifySecureBootDisableReadback(JsonElement payload)
    {
        if (Phase != ForwardPhase.SecureBootOffReadback)
        {
            return SecureBootDisableReconciliationStatus.Invalid;
        }

        SecurityReadbackValidation validation;
        try
        {
            validation = ManifestV2.ValidateSecurityReadback(
                payload,
                "secure-boot-off",
                Manifest.SecurityBaseline,
                Manifest.ApprovedPinSetSha256);
        }
        catch (ReceiptException)
        {
            return SecureBootDisableReconciliationStatus.Invalid;
        }

        if (!SecurityVolumeIdentityMatches(
                validation.BitLockerVolumeIdentitySha256))
        {
            return SecureBootDisableReconciliationStatus.Invalid;
        }
        if (validation.Passed)
        {
            return SecurityBootTransitionMatches(
                    "secure-boot-off",
                    validation.BootIdentitySha256)
                ? SecureBootDisableReconciliationStatus.Ready
                : SecureBootDisableReconciliationStatus.PhysicalActionPending;
        }

        return ManifestV2.IsSecureBootDisablePhysicalActionPending(
                validation,
                Manifest.SecurityBaseline)
            ? SecureBootDisableReconciliationStatus.PhysicalActionPending
            : SecureBootDisableReconciliationStatus.Invalid;
    }

    internal TestSigningEnablementReconciliationStatus
        ClassifyTestSigningEnablementReadback(JsonElement payload)
    {
        if (Phase != ForwardPhase.TestSigningOnReadback)
        {
            return TestSigningEnablementReconciliationStatus.Invalid;
        }

        SecurityReadbackValidation validation;
        try
        {
            validation = ManifestV2.ValidateSecurityReadback(
                payload,
                "testsigning-on",
                Manifest.SecurityBaseline,
                Manifest.ApprovedPinSetSha256);
        }
        catch (ReceiptException)
        {
            return TestSigningEnablementReconciliationStatus.Invalid;
        }
        if (!SecurityVolumeIdentityMatches(
                validation.BitLockerVolumeIdentitySha256))
        {
            return TestSigningEnablementReconciliationStatus.Invalid;
        }

        bool sameBoot = _lastSecurityBootIdentitySha256 is not null &&
            validation.BootIdentitySha256 == _lastSecurityBootIdentitySha256;
        if (validation.Passed)
        {
            return SecurityBootTransitionMatches(
                    "testsigning-on",
                    validation.BootIdentitySha256)
                ? TestSigningEnablementReconciliationStatus.Ready
                : TestSigningEnablementReconciliationStatus.Invalid;
        }
        if (!sameBoot)
        {
            return TestSigningEnablementReconciliationStatus.Invalid;
        }
        if (ManifestV2.IsTestSigningEnablementRebootPending(
                validation,
                Manifest.SecurityBaseline))
        {
            return TestSigningEnablementReconciliationStatus.RebootPending;
        }
        return ManifestV2.IsTestSigningEnablementNotApplied(
                validation,
                Manifest.SecurityBaseline)
            ? TestSigningEnablementReconciliationStatus.NotApplied
            : TestSigningEnablementReconciliationStatus.Invalid;
    }

    private bool SecurityBootTransitionMatches(string phase, string bootIdentitySha256)
    {
        if (_lastSecurityBootIdentitySha256 is null)
        {
            return phase is "pre-security" or "testsigning-restored" or
                "secure-boot-on" or "bitlocker-on";
        }

        bool sameBoot = bootIdentitySha256 == _lastSecurityBootIdentitySha256;
        return phase switch
        {
            "pre-security" => false,
            "bitlocker-suspended" => sameBoot,
            "secure-boot-off" => !sameBoot,
            "testsigning-on" => !sameBoot,
            "testsigning-restored" => !sameBoot,
            "secure-boot-on" => _lastSecurityPhase == "testsigning-restored"
                ? sameBoot
                : !sameBoot,
            "bitlocker-on" => sameBoot,
            _ => false,
        };
    }

    private bool SecurityVolumeIdentityMatches(string volumeIdentitySha256) =>
        _securityBitLockerVolumeIdentitySha256 is null ||
        volumeIdentitySha256 == _securityBitLockerVolumeIdentitySha256;

    private void ApplyInstallWindowStart(string kind, JsonElement payload)
    {
        if (kind != "install-window-start" || _installWindowStarted ||
            _testSigningOnReadbackSha256 is null)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            payload,
            "schema",
            "observerRunSetId",
            "observerRunSha256",
            "readyPublic",
            "testSigningOnReadbackSha256",
            "snapshotFirst",
            "snapshotFirstExitCode",
            "snapshotSecond",
            "snapshotSecondExitCode");
        string runSetId = StrictJson.RequireString(value["observerRunSetId"], 36);
        string observerRunSha256 = ManifestInput.RequireSha256(value["observerRunSha256"]);
        string readyReceipt = ManifestV2.ValidateObserverReadyEvidence(
            value["readyPublic"], Reason.TransitionRejected);
        if (StrictJson.RequireString(value["schema"], 64) !=
                "WVAC_PROTECTED_INSTALL_WINDOW_START_V2" ||
            !ContractPatterns.IsUuidV4(runSetId) ||
            HashUtf8(runSetId) != observerRunSha256 ||
            StrictJson.RequireInteger(value["snapshotFirstExitCode"], 0, 255) != 0 ||
            StrictJson.RequireInteger(value["snapshotSecondExitCode"], 0, 255) != 0 ||
            ManifestInput.RequireSha256(value["testSigningOnReadbackSha256"]) !=
                _testSigningOnReadbackSha256 ||
            !ManifestV2.AudioSnapshotPairMatchesBaseline(
                value["snapshotFirst"], value["snapshotSecond"], Manifest.AudioBaseline) ||
            !_observerRunHashes.Add(observerRunSha256) ||
            !_allPrivateReceiptHashes.Add(readyReceipt))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        _installObserverRunSetId = runSetId;
        _installReadyReceiptSha256 = readyReceipt;
        _installWindowStarted = true;
        Phase = ForwardPhase.DeviceStarted;
    }

    private void ApplyInstallWindowComplete(string kind, JsonElement payload)
    {
        if (kind != "install-window-complete" || !_installWindowStarted ||
            _installWindowCompleted || _installObserverRunSetId is null ||
            _installReadyReceiptSha256 is null || _testSigningOnReadbackSha256 is null)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            payload,
            "schema",
            "observerRunSetId",
            "readyPublic",
            "finalPublic",
            "processExitCode",
            "testSigningOnReadbackSha256",
            "snapshotFirst",
            "snapshotFirstExitCode",
            "snapshotSecond",
            "snapshotSecondExitCode",
            "diagnosticProbeFirst",
            "diagnosticProbeFirstExitCode",
            "diagnosticProbeSecond",
            "diagnosticProbeSecondExitCode",
            "analyzerSelftest");
        int processExitCode = StrictJson.RequireInteger(value["processExitCode"], 0, 255);
        ObserverProcessValidation observer = ManifestV2.ValidateObserverCompletionEvidence(
            value["readyPublic"],
            value["finalPublic"],
            processExitCode,
            600_000,
            Reason.TransitionRejected);
        string finalReceipt = observer.FinalPublicSha256;
        _ = ManifestV2.ValidateLiveHarnessSelftestEvidence(
            value["analyzerSelftest"], Reason.TransitionRejected);
        if (StrictJson.RequireString(value["schema"], 64) !=
                "WVAC_PROTECTED_INSTALL_WINDOW_COMPLETE_V2" ||
            StrictJson.RequireString(value["observerRunSetId"], 36) != _installObserverRunSetId ||
            observer.ReadyPublicSha256 != _installReadyReceiptSha256 ||
            finalReceipt == _installReadyReceiptSha256 ||
            StrictJson.RequireInteger(value["snapshotFirstExitCode"], 0, 255) != 0 ||
            StrictJson.RequireInteger(value["snapshotSecondExitCode"], 0, 255) != 0 ||
            ManifestInput.RequireSha256(value["testSigningOnReadbackSha256"]) !=
                _testSigningOnReadbackSha256 ||
            !ManifestV2.AudioSnapshotPairMatchesPostInstall(
                value["snapshotFirst"],
                value["snapshotSecond"],
                Manifest.AudioBaseline,
                _probeInventorySha256!,
                _probeCountsSha256!) ||
            !ValidateDiagnosticProbePair(
                value["diagnosticProbeFirst"],
                StrictJson.RequireInteger(value["diagnosticProbeFirstExitCode"], 0, 255),
                value["diagnosticProbeSecond"],
                StrictJson.RequireInteger(value["diagnosticProbeSecondExitCode"], 0, 255)) ||
            !_allPrivateReceiptHashes.Add(finalReceipt))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        _installWindowCompleted = true;
        Phase = ForwardPhase.Trials;
    }

    private static bool ValidateDiagnosticProbePair(
        JsonElement first,
        int firstExitCode,
        JsonElement second,
        int secondExitCode)
    {
        if (firstExitCode != 0 || secondExitCode != 0 ||
            !CanonicalElementsEqual(first, second))
        {
            return false;
        }
        try
        {
            Dictionary<string, JsonElement> outer = StrictJson.RequireObject(
                first, "status", "defaults_unchanged", "details");
            Dictionary<string, JsonElement> details = StrictJson.RequireObject(
                outer["details"],
                "endpoint_contract",
                "exact_names",
                "exact_flows",
                "format_supported",
                "volume_ready",
                "duplicate_free",
                "visibility");
            if (StrictJson.RequireString(outer["status"], 64) != "diagnostic_probe_pass" ||
                !StrictJson.RequireBoolean(outer["defaults_unchanged"]) ||
                new[]
                {
                    "endpoint_contract", "exact_names", "exact_flows", "format_supported",
                    "volume_ready", "duplicate_free",
                }.Any(name => !StrictJson.RequireBoolean(details[name])))
            {
                return false;
            }
            ValidateInstalledVisibility(details["visibility"]);
            return true;
        }
        catch (ReceiptException)
        {
            return false;
        }
    }

    private static void ValidateInstalledVisibility(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "candidate_count",
            "active_count",
            "disabled_count",
            "not_present_count",
            "unplugged_count",
            "exact_device_description_count",
            "exact_interface_friendly_name_count",
            "exact_friendly_name_count",
            "composite_friendly_name_count",
            "flow_match_count",
            "enumerated_endpoints",
            "roles");
        if (StrictJson.RequireInteger(value["candidate_count"], 0, 64) != 4 ||
            StrictJson.RequireInteger(value["active_count"], 0, 64) != 4 ||
            StrictJson.RequireInteger(value["disabled_count"], 0, 64) != 0 ||
            StrictJson.RequireInteger(value["not_present_count"], 0, 64) != 0 ||
            StrictJson.RequireInteger(value["unplugged_count"], 0, 64) != 0 ||
            StrictJson.RequireInteger(value["exact_device_description_count"], 0, 64) != 4 ||
            StrictJson.RequireInteger(value["exact_interface_friendly_name_count"], 0, 64) != 4 ||
            StrictJson.RequireInteger(value["flow_match_count"], 0, 64) != 4)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        _ = StrictJson.RequireInteger(value["exact_friendly_name_count"], 0, 4);
        _ = StrictJson.RequireInteger(value["composite_friendly_name_count"], 0, 4);

        Dictionary<string, JsonElement> flows = StrictJson.RequireObject(
            value["enumerated_endpoints"], "render", "capture");
        foreach (string flow in new[] { "render", "capture" })
        {
            Dictionary<string, JsonElement> counts = StrictJson.RequireObject(
                flows[flow], "total_count", "active_count", "disabled_count",
                "not_present_count", "unplugged_count");
            int total = StrictJson.RequireInteger(counts["total_count"], 0, 4_096);
            int sum = new[] { "active_count", "disabled_count", "not_present_count", "unplugged_count" }
                .Sum(name => StrictJson.RequireInteger(counts[name], 0, 4_096));
            if (total != sum)
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }
        }

        Dictionary<string, JsonElement> roles = StrictJson.RequireObject(
            value["roles"], "cable_a_playback", "cable_a_recording",
            "cable_b_playback", "cable_b_recording");
        foreach (JsonElement roleElement in roles.Values)
        {
            Dictionary<string, JsonElement> role = StrictJson.RequireObject(
                roleElement,
                "candidate_count",
                "classification",
                "exact_identity_count",
                "exact_friendly_name_only_count",
                "composite_friendly_name_only_count",
                "active_count",
                "disabled_count",
                "not_present_count",
                "unplugged_count",
                "flow_match_count");
            if (StrictJson.RequireInteger(role["candidate_count"], 0, 16) != 1 ||
                StrictJson.RequireString(role["classification"], 32) != "exact_identity" ||
                StrictJson.RequireInteger(role["exact_identity_count"], 0, 16) != 1 ||
                StrictJson.RequireInteger(role["active_count"], 0, 16) != 1 ||
                StrictJson.RequireInteger(role["disabled_count"], 0, 16) != 0 ||
                StrictJson.RequireInteger(role["not_present_count"], 0, 16) != 0 ||
                StrictJson.RequireInteger(role["unplugged_count"], 0, 16) != 0 ||
                StrictJson.RequireInteger(role["flow_match_count"], 0, 16) != 1)
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }
            _ = StrictJson.RequireInteger(role["exact_friendly_name_only_count"], 0, 1);
            _ = StrictJson.RequireInteger(role["composite_friendly_name_only_count"], 0, 1);
        }
    }

    private void ApplyInstallSelector(string kind, JsonElement payload)
    {
        if (kind != "install-selector")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            payload,
            "selectorSha256",
            "selector",
            "deviceInstanceSha256",
            "publishedInfSha256",
            "installedInfSha256",
            "sourceAndPackageBindingSha256",
            "pass");
        if (ManifestInput.RequireSha256(value["sourceAndPackageBindingSha256"]) != BindingDigests.SourceAndPackage(Manifest))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        _selectorSha256 = RequireCanonicalObjectSha256(value, "selectorSha256", "selector");
        Dictionary<string, JsonElement> selector = StrictJson.RequireObject(
            value["selector"],
            "schema",
            "runId",
            "deviceInstanceId",
            "publishedInf");
        string runId = StrictJson.RequireString(selector["runId"], 36);
        string deviceInstanceId = StrictJson.RequireString(selector["deviceInstanceId"], 256);
        string publishedInf = StrictJson.RequireString(selector["publishedInf"], 32);
        string expectedDevice = ExpectedDeviceInstanceId(Manifest.RunId);
        if (StrictJson.RequireString(selector["schema"], 64) != ContractConstants.EndpointSelectorSchema ||
            runId != Manifest.RunId ||
            deviceInstanceId != expectedDevice ||
            !ContractPatterns.IsPublishedInf(publishedInf) ||
            ManifestInput.RequireSha256(value["deviceInstanceSha256"]) != HashUtf8(deviceInstanceId) ||
            ManifestInput.RequireSha256(value["publishedInfSha256"]) != HashUtf8(publishedInf))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        string installedInf = ManifestInput.RequireSha256(value["installedInfSha256"]);
        if (!_mutationSelectors.TryGetValue("create-root-device", out MutationSelectorFacts? deviceSelector) ||
            !_mutationSelectors.TryGetValue("install-driver-package", out MutationSelectorFacts? packageSelector) ||
            deviceSelector.DeviceInstanceId != deviceInstanceId ||
            packageSelector.DeviceInstanceId != deviceInstanceId ||
            packageSelector.PublishedInf != publishedInf ||
            packageSelector.InstalledInfSha256 != installedInf)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        if (!StrictJson.RequireBoolean(value["pass"]))
        {
            FailureRecorded = true;
            return;
        }

        Phase = ForwardPhase.ProbeOne;
    }

    private void ApplyProbe(string kind, JsonElement payload, int expectedSample, ForwardPhase next)
    {
        if (kind != "post-install-probe")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            payload,
            "sample",
            "probeReceiptSha256",
            "probeReceipt",
            "attestationHmacSha256",
            "audioInventorySha256",
            "countVectorSha256",
            "activeEndpointCount",
            "pass");
        if (StrictJson.RequireInteger(value["sample"], 1, 2) != expectedSample ||
            StrictJson.RequireInteger(value["activeEndpointCount"], 0, 64) != 4)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        string receiptSha256 = RequireCanonicalObjectSha256(
            value,
            "probeReceiptSha256",
            "probeReceipt");
        string attestation = ManifestInput.RequireSha256(value["attestationHmacSha256"]);
        string inventory = ManifestInput.RequireSha256(value["audioInventorySha256"]);
        string counts = ManifestInput.RequireSha256(value["countVectorSha256"]);
        bool pass = StrictJson.RequireBoolean(value["pass"]);
        ValidateProbeReceipt(
            value["probeReceipt"],
            receiptSha256,
            expectedSample,
            attestation,
            inventory,
            counts,
            pass);
        if (!_allPrivateReceiptHashes.Add(receiptSha256))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        if (expectedSample == 1)
        {
            _probeAttestationHmac = attestation;
            _probeInventorySha256 = inventory;
            _probeCountsSha256 = counts;
        }
        else if (attestation != _probeAttestationHmac ||
                 inventory != _probeInventorySha256 ||
                 counts != _probeCountsSha256)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        if (!pass)
        {
            FailureRecorded = true;
            return;
        }

        if (expectedSample == 2)
        {
            _commonProofBindingSha256 = BindingDigests.Proof(
                ManifestSha256,
                _selectorSha256!,
                _probeAttestationHmac!,
                _probeInventorySha256!,
                _probeCountsSha256!);
        }

        Phase = next;
    }

    private void ApplyTrial(string kind, JsonElement payload)
    {
        if (TrialIndex >= TrialMatrix.All.Count)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        TrialDefinition trial = TrialMatrix.All[TrialIndex];
        if (TrialStep == 0)
        {
            ApplyObserverReady(kind, payload, trial);
        }
        else if (TrialStep == 1)
        {
            ApplyVerifyComplete(kind, payload, trial);
        }
        else
        {
            ApplyObserverComplete(kind, payload, trial);
        }
    }

    private void ApplyObserverReady(string kind, JsonElement payload, TrialDefinition trial)
    {
        if (kind != "observer-ready")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> value = RequireTrialPayload(
            payload,
            trial,
            "observerRunSha256",
            "readyReceiptSha256",
            "readyReceipt",
            "commonBindingSha256",
            "ready",
            "pass");
        string observerRun = ManifestInput.RequireSha256(value["observerRunSha256"]);
        string readyReceipt = RequireCanonicalObjectSha256(value, "readyReceiptSha256", "readyReceipt");
        RequireCommonBinding(value);
        bool ready = StrictJson.RequireBoolean(value["ready"]);
        bool pass = StrictJson.RequireBoolean(value["pass"]);
        string observerRunSetId = ValidateObserverReadyReceipt(
            value["readyReceipt"],
            trial,
            observerRun,
            readyReceipt,
            ready,
            pass);
        if (ready != pass ||
            !_observerRunHashes.Add(observerRun) ||
            !_allPrivateReceiptHashes.Add(readyReceipt))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        _currentObserverRunSha256 = observerRun;
        _currentObserverRunSetId = observerRunSetId;
        _currentReadyReceiptSha256 = readyReceipt;

        if (!pass)
        {
            FailureRecorded = true;
            return;
        }

        TrialStep = 1;
    }

    private void ApplyVerifyComplete(string kind, JsonElement payload, TrialDefinition trial)
    {
        if (kind != "verify-complete")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> value = RequireTrialPayload(
            payload,
            trial,
            "verifyReceiptSha256",
            "verifyReceipt",
            "attestationHmacSha256",
            "commonBindingSha256",
            "status",
            "exitCode",
            "pass");
        string receipt = RequireCanonicalObjectSha256(value, "verifyReceiptSha256", "verifyReceipt");
        string attestation = ManifestInput.RequireSha256(value["attestationHmacSha256"]);
        RequireCommonBinding(value);
        string status = StrictJson.RequireString(value["status"], 64);
        int exitCode = StrictJson.RequireInteger(value["exitCode"], 0, 255);
        bool pass = StrictJson.RequireBoolean(value["pass"]);
        bool exactPass = status == "verify_pass" && exitCode == 0;
        bool exactFail = status != "verify_pass" && exitCode != 0;
        if ((!exactPass && !exactFail) || pass != exactPass)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        ValidateVerifyReceipt(
            value["verifyReceipt"],
            trial,
            receipt,
            attestation,
            status,
            exitCode,
            pass);
        if (attestation != _probeAttestationHmac || !_allPrivateReceiptHashes.Add(receipt))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        if (!pass)
        {
            FailureRecorded = true;
            return;
        }

        _currentVerifyReceiptSha256 = receipt;
        TrialStep = 2;
    }

    private void ApplyObserverComplete(string kind, JsonElement payload, TrialDefinition trial)
    {
        if (kind != "observer-complete")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> value = RequireTrialPayload(
            payload,
            trial,
            "observerRunSha256",
            "observerReceiptSha256",
            "observerReceipt",
            "commonBindingSha256",
            "status",
            "exitCode",
            "pass");
        string observerRun = ManifestInput.RequireSha256(value["observerRunSha256"]);
        string receipt = RequireCanonicalObjectSha256(value, "observerReceiptSha256", "observerReceipt");
        RequireCommonBinding(value);
        string status = StrictJson.RequireString(value["status"], 16);
        int exitCode = StrictJson.RequireInteger(value["exitCode"], 0, 255);
        bool pass = StrictJson.RequireBoolean(value["pass"]);
        bool exactPass = status == "PASS" && exitCode == 0;
        bool exactFail = status is "FAIL" or "NOT_PROVEN" or "INVALID" && exitCode != 0;
        if ((!exactPass && !exactFail) || pass != exactPass)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        ValidateObserverReceipt(
            value["observerReceipt"],
            trial,
            receipt,
            observerRun,
            status,
            exitCode,
            pass);
        if (observerRun != _currentObserverRunSha256 ||
            !_allPrivateReceiptHashes.Add(receipt))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        if (!pass)
        {
            FailureRecorded = true;
            return;
        }

        _verifyReceiptHashes.Add(_currentVerifyReceiptSha256!);
        _observerReceiptHashes.Add(receipt);
        _currentObserverRunSha256 = null;
        _currentObserverRunSetId = null;
        _currentReadyReceiptSha256 = null;
        _currentVerifyReceiptSha256 = null;
        TrialIndex++;
        TrialStep = 0;
        if (TrialIndex == TrialMatrix.All.Count)
        {
            Phase = ForwardPhase.Rollback;
        }
    }

    private static Dictionary<string, JsonElement> RequireTrialPayload(
        JsonElement payload,
        TrialDefinition trial,
        params string[] additionalNames)
    {
        string[] baseNames =
        [
            "trialId",
            "order",
            "stageOrder",
            "stage",
            "mode",
            "case",
            "seconds",
            "observerDurationMilliseconds",
            "verifyReceiptId",
            "observerReceiptId",
        ];
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            payload,
            [.. baseNames, .. additionalNames]);
        if (StrictJson.RequireString(value["trialId"], 64) != trial.TrialId ||
            StrictJson.RequireInteger(value["order"], 1, 18) != trial.Order ||
            StrictJson.RequireInteger(value["stageOrder"], 1, 3) != trial.StageOrder ||
            StrictJson.RequireString(value["stage"], 32) != trial.Stage ||
            StrictJson.RequireString(value["mode"], 16) != trial.Mode ||
            StrictJson.RequireString(value["case"], 16) != trial.Case ||
            StrictJson.RequireInteger(value["seconds"], 3, 1800) != trial.Seconds ||
            StrictJson.RequireInteger(
                value["observerDurationMilliseconds"],
                1_000,
                2_100_000) != trial.ObserverDurationMilliseconds ||
            StrictJson.RequireString(value["verifyReceiptId"], 96) != trial.VerifyReceiptId ||
            StrictJson.RequireString(value["observerReceiptId"], 96) != trial.ObserverReceiptId)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return value;
    }

    private void RequireCommonBinding(Dictionary<string, JsonElement> value)
    {
        if (ManifestInput.RequireSha256(value["commonBindingSha256"]) != CommonProofBindingSha256)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
    }

    private static string RequireCanonicalObjectSha256(
        Dictionary<string, JsonElement> value,
        string sha256Name,
        string objectName)
    {
        if (value[objectName].ValueKind != JsonValueKind.Object)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        string claimed = ManifestInput.RequireSha256(value[sha256Name]);
        byte[] canonical = StrictJson.Canonicalize(value[objectName]);
        try
        {
            if (StrictJson.Sha256Hex(canonical) != claimed)
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }

            return claimed;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private MutationSelectorFacts ValidateMutationSelector(
        JsonElement element,
        string selectorSha256,
        string forward,
        string inverse,
        bool completedPass)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schema",
            "runId",
            "manifestSha256",
            "forwardId",
            "inverseId",
            "targetScopeSha256",
            "sourceAndPackageBindingSha256",
            "selectorType",
            "selectorData");
        string expectedType = forward switch
        {
            "create-test-certificate" => "certificate",
            "create-signed-assets" => "signed-assets",
            "suspend-bitlocker" => "bitlocker",
            "disable-secure-boot" => "secure-boot",
            "enable-testsigning" => "testsigning",
            "create-root-device" => "root-device",
            "install-driver-package" => "driver-package",
            _ => throw new ReceiptException(Reason.TransitionRejected),
        };
        if (StrictJson.RequireString(value["schema"], 64) != ContractConstants.RollbackSelectorSchema ||
            StrictJson.RequireString(value["runId"], 36) != Manifest.RunId ||
            ManifestInput.RequireSha256(value["manifestSha256"]) != ManifestSha256 ||
            StrictJson.RequireString(value["forwardId"], 32) != forward ||
            StrictJson.RequireString(value["inverseId"], 32) != inverse ||
            ManifestInput.RequireSha256(value["targetScopeSha256"]) != Manifest.TargetScopeSha256 ||
            ManifestInput.RequireSha256(value["sourceAndPackageBindingSha256"]) !=
                BindingDigests.SourceAndPackage(Manifest) ||
            StrictJson.RequireString(value["selectorType"], 32) != expectedType)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        JsonElement data = value["selectorData"];
        if (!completedPass &&
            data.ValueKind == JsonValueKind.Object &&
            data.TryGetProperty("realization", out _))
        {
            return forward switch
            {
                "create-test-certificate" => ValidatePartialCertificateSelector(
                    data, selectorSha256, forward),
                "create-signed-assets" => ValidatePartialSignedAssetsSelector(
                    data, selectorSha256, forward),
                _ => throw new ReceiptException(Reason.TransitionRejected),
            };
        }
        return forward switch
        {
            "create-test-certificate" => ValidateCertificateSelector(data, selectorSha256, forward),
            "create-signed-assets" => ValidateSignedAssetsSelector(data, selectorSha256, forward),
            "suspend-bitlocker" => ValidateBitLockerSelector(data, selectorSha256, forward),
            "disable-secure-boot" => ValidateSecureBootSelector(data, selectorSha256, forward),
            "enable-testsigning" => ValidateTestSigningSelector(data, selectorSha256, forward),
            "create-root-device" => ValidateRootDeviceSelector(data, selectorSha256, forward),
            "install-driver-package" => ValidateDriverPackageSelector(
                data,
                selectorSha256,
                forward,
                completedPass),
            _ => throw new ReceiptException(Reason.TransitionRejected),
        };
    }

    private MutationSelectorFacts ValidateCertificateSelector(
        JsonElement element,
        string selectorSha256,
        string forward)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "subject",
            "friendlyName",
            "thumbprint",
            "publicDerSha256",
            "keyContainerSha256",
            "storeSetSha256");
        string expectedSubject = $"CN=WVAC Test {Manifest.RunId}";
        string expectedFriendlyName = $"WVAC Test {Manifest.RunId}";
        string thumbprint = StrictJson.RequireString(value["thumbprint"], 40);
        string publicDer = ManifestInput.RequireSha256(value["publicDerSha256"]);
        string keyContainer = ManifestInput.RequireSha256(value["keyContainerSha256"]);
        string storeSet = ManifestInput.RequireSha256(value["storeSetSha256"]);
        string expectedKeyContainerName = ExpectedCertificateKeyContainerName();
        if (StrictJson.RequireString(value["subject"], 96) != expectedSubject ||
            StrictJson.RequireString(value["friendlyName"], 96) != expectedFriendlyName ||
            !ContractPatterns.IsCertificateThumbprint(thumbprint) ||
            keyContainer != HashUtf8(expectedKeyContainerName) ||
            storeSet != BindingDigests.CertificateRollbackScope())
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return new MutationSelectorFacts(
            selectorSha256,
            forward,
            CertificatePublicDerSha256: publicDer,
            CertificateThumbprintSha256: HashUtf8(thumbprint),
            CertificateKeyContainerSha256: keyContainer,
            CertificateStoreSetSha256: storeSet,
            CertificateKeyContainerName: expectedKeyContainerName,
            CertificateKeyPresent: true,
            CertificateMyStorePresent: true,
            CertificateRootStorePresent: true,
            CertificateTrustedPublisherStorePresent: true);
    }

    private MutationSelectorFacts ValidatePartialCertificateSelector(
        JsonElement element,
        string selectorSha256,
        string forward)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "realization",
            "subject",
            "friendlyName",
            "keyStorageProvider",
            "machineKey",
            "keyContainerName",
            "keyContainerSha256",
            "keyPresent",
            "myStorePresent",
            "rootStorePresent",
            "trustedPublisherStorePresent",
            "thumbprint",
            "publicDerSha256",
            "cleanupOrder");
        string expectedSubject = $"CN=WVAC Test {Manifest.RunId}";
        string expectedFriendlyName = $"WVAC Test {Manifest.RunId}";
        string expectedKeyContainerName = ExpectedCertificateKeyContainerName();
        bool keyPresent = StrictJson.RequireBoolean(value["keyPresent"]);
        bool myPresent = StrictJson.RequireBoolean(value["myStorePresent"]);
        bool rootPresent = StrictJson.RequireBoolean(value["rootStorePresent"]);
        bool trustedPresent = StrictJson.RequireBoolean(
            value["trustedPublisherStorePresent"]);
        string? thumbprint = value["thumbprint"].ValueKind == JsonValueKind.Null
            ? null
            : StrictJson.RequireString(value["thumbprint"], 40);
        string? publicDer = value["publicDerSha256"].ValueKind == JsonValueKind.Null
            ? null
            : ManifestInput.RequireSha256(value["publicDerSha256"]);
        string[] cleanupOrder = value["cleanupOrder"].ValueKind == JsonValueKind.Array
            ? value["cleanupOrder"].EnumerateArray()
                .Select(static item => StrictJson.RequireString(item, 32))
                .ToArray()
            : [];
        bool certificatePresent = myPresent || rootPresent || trustedPresent;
        if (StrictJson.RequireString(value["realization"], 16) != "partial" ||
            StrictJson.RequireString(value["subject"], 96) != expectedSubject ||
            StrictJson.RequireString(value["friendlyName"], 96) != expectedFriendlyName ||
            StrictJson.RequireString(value["keyStorageProvider"], 64) !=
                "Microsoft Software Key Storage Provider" ||
            !StrictJson.RequireBoolean(value["machineKey"]) ||
            StrictJson.RequireString(value["keyContainerName"], 64) !=
                expectedKeyContainerName ||
            ManifestInput.RequireSha256(value["keyContainerSha256"]) !=
                HashUtf8(expectedKeyContainerName) ||
            (certificatePresent && !keyPresent) ||
            (rootPresent && !myPresent) ||
            (trustedPresent && !rootPresent) ||
            (certificatePresent &&
                (thumbprint is null || publicDer is null ||
                 !ContractPatterns.IsCertificateThumbprint(thumbprint))) ||
            (!certificatePresent && (thumbprint is not null || publicDer is not null)) ||
            !cleanupOrder.SequenceEqual(
                new[] { "TrustedPublisher", "Root", "My", "CngKey" },
                StringComparer.Ordinal))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return new MutationSelectorFacts(
            selectorSha256,
            forward,
            PartialRealization: true,
            CertificatePublicDerSha256: publicDer,
            CertificateThumbprintSha256: thumbprint is null ? null : HashUtf8(thumbprint),
            CertificateKeyContainerSha256: HashUtf8(expectedKeyContainerName),
            CertificateKeyContainerName: expectedKeyContainerName,
            CertificateKeyPresent: keyPresent,
            CertificateMyStorePresent: myPresent,
            CertificateRootStorePresent: rootPresent,
            CertificateTrustedPublisherStorePresent: trustedPresent);
    }

    private MutationSelectorFacts ValidateSignedAssetsSelector(
        JsonElement element,
        string selectorSha256,
        string forward)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "canonicalPackageBindingSha256",
            "signedInfSha256",
            "signedSysSha256",
            "signedCatSha256");
        if (ManifestInput.RequireSha256(value["canonicalPackageBindingSha256"]) !=
            BindingDigests.Package(Manifest))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return new MutationSelectorFacts(
            selectorSha256,
            forward,
            SignedInfSha256: ManifestInput.RequireSha256(value["signedInfSha256"]),
            SignedSysSha256: ManifestInput.RequireSha256(value["signedSysSha256"]),
            SignedCatSha256: ManifestInput.RequireSha256(value["signedCatSha256"]),
            SignedAssetState: "present");
    }

    private MutationSelectorFacts ValidatePartialSignedAssetsSelector(
        JsonElement element,
        string selectorSha256,
        string forward)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "realization",
            "canonicalPackageBindingSha256",
            "assetState",
            "files");
        Dictionary<string, JsonElement> files = StrictJson.RequireObject(
            value["files"],
            "VirtualAudioCable.inf",
            "wvac.sys",
            "wvac.cat");
        string assetState = StrictJson.RequireString(value["assetState"], 16);
        string? inf = RequireNullableSha256(files["VirtualAudioCable.inf"]);
        string? sys = RequireNullableSha256(files["wvac.sys"]);
        string? cat = RequireNullableSha256(files["wvac.cat"]);
        int presentCount = new[] { inf, sys, cat }.Count(static hash => hash is not null);
        bool stateMatches = assetState switch
        {
            "absent" => presentCount == 0,
            "staging" => presentCount is >= 1 and <= 3,
            "present" => presentCount == 3,
            _ => false,
        };
        if (StrictJson.RequireString(value["realization"], 16) != "partial" ||
            ManifestInput.RequireSha256(value["canonicalPackageBindingSha256"]) !=
                BindingDigests.Package(Manifest) ||
            !stateMatches)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return new MutationSelectorFacts(
            selectorSha256,
            forward,
            PartialRealization: true,
            SignedInfSha256: inf,
            SignedSysSha256: sys,
            SignedCatSha256: cat,
            SignedAssetState: assetState);
    }

    private MutationSelectorFacts ValidateBitLockerSelector(
        JsonElement element,
        string selectorSha256,
        string forward)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "volumeIdentitySha256",
            "baselineReadbackSha256",
            "baselineProtection");
        _ = ManifestInput.RequireSha256(value["volumeIdentitySha256"]);
        if (ManifestInput.RequireSha256(value["baselineReadbackSha256"]) !=
                Manifest.BaselineSha256 ||
            StrictJson.RequireString(value["baselineProtection"], 8) != "On")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return new MutationSelectorFacts(selectorSha256, forward);
    }

    private MutationSelectorFacts ValidateSecureBootSelector(
        JsonElement element,
        string selectorSha256,
        string forward)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "baselineReadbackSha256",
            "baselineEnabled");
        if (ManifestInput.RequireSha256(value["baselineReadbackSha256"]) !=
                Manifest.BaselineSha256 ||
            StrictJson.RequireBoolean(value["baselineEnabled"]) !=
                Manifest.SecurityBaseline.GetProperty("secureBoot").GetBoolean())
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return new MutationSelectorFacts(selectorSha256, forward);
    }

    private MutationSelectorFacts ValidateTestSigningSelector(
        JsonElement element,
        string selectorSha256,
        string forward)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "baselineReadbackSha256",
            "elementPresent",
            "elementValue");
        if (ManifestInput.RequireSha256(value["baselineReadbackSha256"]) !=
            Manifest.BaselineSha256)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        bool present = StrictJson.RequireBoolean(value["elementPresent"]);
        JsonElement baselinePresent = Manifest.SecurityBaseline.GetProperty(
            "bcdTestSigningElementPresent");
        JsonElement baselineValue = Manifest.SecurityBaseline.GetProperty(
            "bcdTestSigningValue");
        if (present != baselinePresent.GetBoolean() ||
            value["elementValue"].ValueKind != baselineValue.ValueKind ||
            (present && value["elementValue"].GetBoolean() != baselineValue.GetBoolean()) ||
            (!present && value["elementValue"].ValueKind != JsonValueKind.Null))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return new MutationSelectorFacts(selectorSha256, forward);
    }

    private MutationSelectorFacts ValidateRootDeviceSelector(
        JsonElement element,
        string selectorSha256,
        string forward)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "deviceInstanceId",
            "hardwareId");
        string device = StrictJson.RequireString(value["deviceInstanceId"], 256);
        if (device != ExpectedDeviceInstanceId(Manifest.RunId) ||
            StrictJson.RequireString(value["hardwareId"], 64) != "Root\\FukaminVirtualAudioCable")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return new MutationSelectorFacts(selectorSha256, forward, DeviceInstanceId: device);
    }

    private MutationSelectorFacts ValidateDriverPackageSelector(
        JsonElement element,
        string selectorSha256,
        string forward,
        bool completedPass)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "deviceInstanceId",
            "publishedInf",
            "provider",
            "originalInf",
            "installedInfSha256");
        string device = StrictJson.RequireString(value["deviceInstanceId"], 256);
        string publishedInf = StrictJson.RequireString(value["publishedInf"], 32);
        string provider = StrictJson.RequireString(value["provider"], 64);
        string originalInf = StrictJson.RequireString(value["originalInf"], 64);
        string installedInf = ManifestInput.RequireSha256(value["installedInfSha256"]);
        if (device != ExpectedDeviceInstanceId(Manifest.RunId) ||
            !ContractPatterns.IsPublishedInf(publishedInf) ||
            !ContractPatterns.IsDriverProviderReadback(provider) ||
            !ContractPatterns.IsOriginalInfReadback(originalInf) ||
            (completedPass &&
                (provider != "Fukamin Lab" || originalInf != "VirtualAudioCable.inf")))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return new MutationSelectorFacts(
            selectorSha256,
            forward,
            DeviceInstanceId: device,
            PublishedInf: publishedInf,
            InstalledInfSha256: installedInf);
    }

    private void ValidateProbeReceipt(
        JsonElement element,
        string receiptSha256,
        int sample,
        string attestation,
        string inventory,
        string counts,
        bool pass)
    {
        _ = receiptSha256;
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schema",
            "runId",
            "manifestSha256",
            "sourceCommit",
            "sourceTree",
            "packageSha256",
            "toolPins",
            "baselineSha256",
            "selectorSha256",
            "sample",
            "snapshotResult",
            "snapshotExitCode",
            "attestationResult",
            "attestationExitCode",
            "pass");
        if (StrictJson.RequireString(value["schema"], 64) != ContractConstants.ProbeReceiptSchema ||
            StrictJson.RequireString(value["runId"], 36) != Manifest.RunId ||
            ManifestInput.RequireSha256(value["manifestSha256"]) != ManifestSha256 ||
            StrictJson.RequireString(value["sourceCommit"], 40) != Manifest.SourceCommit ||
            StrictJson.RequireString(value["sourceTree"], 40) != Manifest.SourceTree ||
            ManifestInput.RequireSha256(value["baselineSha256"]) != Manifest.BaselineSha256 ||
            ManifestInput.RequireSha256(value["selectorSha256"]) != _selectorSha256 ||
            StrictJson.RequireInteger(value["sample"], 1, 2) != sample ||
            StrictJson.RequireBoolean(value["pass"]) != pass)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        RequireExactHashMap(value["packageSha256"], Manifest.PackageSha256);
        RequireExactHashMap(value["toolPins"], Manifest.ToolPins);
        int snapshotExit = StrictJson.RequireInteger(value["snapshotExitCode"], 0, 255);
        int attestationExit = StrictJson.RequireInteger(value["attestationExitCode"], 0, 255);
        ValidateSnapshotPublicResult(value["snapshotResult"], inventory, counts, pass, snapshotExit);
        ValidateAttestationPublicResult(value["attestationResult"], attestation, pass, attestationExit);
        if (pass && (snapshotExit != 0 || attestationExit != 0))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
    }

    private string ValidateObserverReadyReceipt(
        JsonElement element,
        TrialDefinition trial,
        string observerRunSha256,
        string receiptSha256,
        bool ready,
        bool pass)
    {
        _ = receiptSha256;
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schema",
            "binding",
            "trial",
            "observerRunSetId",
            "observerRunSha256",
            "publicReady",
            "ready");
        string runSetId = StrictJson.RequireString(value["observerRunSetId"], 36);
        if (StrictJson.RequireString(value["schema"], 64) !=
                ContractConstants.ObserverReadyReceiptSchema ||
            !ContractPatterns.IsUuidV4(runSetId) ||
            ManifestInput.RequireSha256(value["observerRunSha256"]) != observerRunSha256 ||
            HashUtf8(runSetId) != observerRunSha256 ||
            StrictJson.RequireBoolean(value["ready"]) != ready ||
            ready != pass)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        ValidateReceiptBinding(value["binding"]);
        ValidateReceiptTrial(value["trial"], trial);
        if (ready)
        {
            ValidateObserverPublicReady(value["publicReady"]);
        }
        else if (value["publicReady"].ValueKind != JsonValueKind.Null)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return runSetId;
    }

    private void ValidateVerifyReceipt(
        JsonElement element,
        TrialDefinition trial,
        string receiptSha256,
        string attestation,
        string status,
        int exitCode,
        bool pass)
    {
        _ = receiptSha256;
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schema",
            "binding",
            "trial",
            "publicResult",
            "processExitCode",
            "status",
            "attestationHmacSha256");
        if (StrictJson.RequireString(value["schema"], 64) != ContractConstants.VerifyReceiptSchema ||
            StrictJson.RequireString(value["status"], 64) != status ||
            StrictJson.RequireInteger(value["processExitCode"], 0, 255) != exitCode ||
            ManifestInput.RequireSha256(value["attestationHmacSha256"]) != attestation)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        ValidateReceiptBinding(value["binding"]);
        ValidateReceiptTrial(value["trial"], trial);
        ValidateVerifyPublicResult(value["publicResult"], trial, attestation, status, exitCode, pass);
    }

    private void ValidateObserverReceipt(
        JsonElement element,
        TrialDefinition trial,
        string receiptSha256,
        string observerRunSha256,
        string status,
        int exitCode,
        bool pass)
    {
        _ = receiptSha256;
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schema",
            "binding",
            "trial",
            "observerRunSetId",
            "observerRunSha256",
            "readyReceiptSha256",
            "publicReady",
            "publicSummary",
            "processExitCode",
            "status");
        string runSetId = StrictJson.RequireString(value["observerRunSetId"], 36);
        if (StrictJson.RequireString(value["schema"], 64) != ContractConstants.ObserverReceiptSchema ||
            runSetId != _currentObserverRunSetId ||
            ManifestInput.RequireSha256(value["observerRunSha256"]) != observerRunSha256 ||
            HashUtf8(runSetId) != observerRunSha256 ||
            ManifestInput.RequireSha256(value["readyReceiptSha256"]) != _currentReadyReceiptSha256 ||
            StrictJson.RequireInteger(value["processExitCode"], 0, 255) != exitCode ||
            StrictJson.RequireString(value["status"], 16) != status)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        ValidateReceiptBinding(value["binding"]);
        ValidateReceiptTrial(value["trial"], trial);
        ValidateObserverPublicReady(value["publicReady"]);
        ValidateObserverPublicSummary(value["publicSummary"], status, exitCode, pass);
    }

    private void ValidateReceiptBinding(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schema",
            "runId",
            "manifestSha256",
            "sourceCommit",
            "sourceTree",
            "sourceClean",
            "packageSha256",
            "toolPins",
            "baselineSha256",
            "initialResidueSha256",
            "selectorSha256",
            "postInstallAttestationHmacSha256",
            "postInstallAudioInventorySha256",
            "postInstallCountVectorSha256",
            "commonBindingSha256");
        if (StrictJson.RequireString(value["schema"], 64) != ContractConstants.ReceiptBindingSchema ||
            StrictJson.RequireString(value["runId"], 36) != Manifest.RunId ||
            ManifestInput.RequireSha256(value["manifestSha256"]) != ManifestSha256 ||
            StrictJson.RequireString(value["sourceCommit"], 40) != Manifest.SourceCommit ||
            StrictJson.RequireString(value["sourceTree"], 40) != Manifest.SourceTree ||
            !StrictJson.RequireBoolean(value["sourceClean"]) ||
            ManifestInput.RequireSha256(value["baselineSha256"]) != Manifest.BaselineSha256 ||
            ManifestInput.RequireSha256(value["initialResidueSha256"]) != Manifest.InitialResidueSha256 ||
            ManifestInput.RequireSha256(value["selectorSha256"]) != _selectorSha256 ||
            ManifestInput.RequireSha256(value["postInstallAttestationHmacSha256"]) != _probeAttestationHmac ||
            ManifestInput.RequireSha256(value["postInstallAudioInventorySha256"]) != _probeInventorySha256 ||
            ManifestInput.RequireSha256(value["postInstallCountVectorSha256"]) != _probeCountsSha256 ||
            ManifestInput.RequireSha256(value["commonBindingSha256"]) != CommonProofBindingSha256)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        RequireExactHashMap(value["packageSha256"], Manifest.PackageSha256);
        RequireExactHashMap(value["toolPins"], Manifest.ToolPins);
    }

    private static void ValidateReceiptTrial(JsonElement element, TrialDefinition trial)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "order",
            "id",
            "stageOrder",
            "stage",
            "mode",
            "case",
            "seconds",
            "observerDurationMilliseconds",
            "verifyReceiptId",
            "observerReceiptId");
        if (StrictJson.RequireInteger(value["order"], 1, 18) != trial.Order ||
            StrictJson.RequireString(value["id"], 64) != trial.TrialId ||
            StrictJson.RequireInteger(value["stageOrder"], 1, 3) != trial.StageOrder ||
            StrictJson.RequireString(value["stage"], 32) != trial.Stage ||
            StrictJson.RequireString(value["mode"], 16) != trial.Mode ||
            StrictJson.RequireString(value["case"], 16) != trial.Case ||
            StrictJson.RequireInteger(value["seconds"], 3, 1_800) != trial.Seconds ||
            StrictJson.RequireInteger(value["observerDurationMilliseconds"], 1_000, 2_100_000) !=
                trial.ObserverDurationMilliseconds ||
            StrictJson.RequireString(value["verifyReceiptId"], 96) != trial.VerifyReceiptId ||
            StrictJson.RequireString(value["observerReceiptId"], 96) != trial.ObserverReceiptId)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
    }

    private static void ValidateSnapshotPublicResult(
        JsonElement element,
        string inventory,
        string counts,
        bool pass,
        int exitCode)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "status",
            "defaults_unchanged",
            "details");
        string status = StrictJson.RequireString(value["status"], 32);
        bool defaultsUnchanged = StrictJson.RequireBoolean(value["defaults_unchanged"]);
        Dictionary<string, JsonElement> details = StrictJson.RequireObject(
            value["details"],
            "defaultDigest",
            "audioInventoryDigest",
            "counts");
        _ = RequireWireSha256(details["defaultDigest"]);
        if (RequireWireSha256(details["audioInventoryDigest"]) != inventory ||
            CanonicalObjectSha256(details["counts"]) != counts ||
            (pass && (status != "snapshot_digest" || !defaultsUnchanged || exitCode != 0)))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        ValidateCountVector(details["counts"]);
    }

    private static void ValidateAttestationPublicResult(
        JsonElement element,
        string attestation,
        bool pass,
        int exitCode)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "status",
            "defaults_unchanged",
            "details");
        string status = StrictJson.RequireString(value["status"], 64);
        bool defaultsUnchanged = StrictJson.RequireBoolean(value["defaults_unchanged"]);
        Dictionary<string, JsonElement> details = ValidateAttestationDetails(value["details"], attestation);
        if (pass &&
            (status != "attestation_probe_pass" ||
             !defaultsUnchanged ||
             exitCode != 0 ||
             !AttestationDetailsPass(details)))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
    }

    private static void ValidateVerifyPublicResult(
        JsonElement element,
        TrialDefinition trial,
        string attestation,
        string status,
        int exitCode,
        bool pass)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "status",
            "defaults_unchanged",
            "details");
        if (StrictJson.RequireString(value["status"], 64) != status ||
            (pass && (!StrictJson.RequireBoolean(value["defaults_unchanged"]) || exitCode != 0)))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> details = StrictJson.RequireObject(
            value["details"],
            "endpoint_attestation",
            "audio");
        Dictionary<string, JsonElement> attestationDetails = ValidateAttestationDetails(
            details["endpoint_attestation"],
            attestation);
        if (pass && !AttestationDetailsPass(attestationDetails))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        ValidateAudioPublicDetails(details["audio"], trial, pass);
    }

    private static Dictionary<string, JsonElement> ValidateAttestationDetails(
        JsonElement element,
        string expectedHmac)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schema",
            "attested",
            "root_contract_matched",
            "target_endpoint_count",
            "active_target_endpoint_count",
            "container_binding_matched",
            "runtime_topology_contract_matched",
            "policy_format_volume_matched",
            "identity_stable",
            "evidence_hmac_sha256",
            "failure_reason");
        if (StrictJson.RequireString(value["schema"], 64) != "WVAC_ENDPOINT_ATTESTATION_V1" ||
            RequireWireSha256(value["evidence_hmac_sha256"]) != expectedHmac)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return value;
    }

    private static bool AttestationDetailsPass(Dictionary<string, JsonElement> value)
    {
        return StrictJson.RequireBoolean(value["attested"]) &&
               StrictJson.RequireBoolean(value["root_contract_matched"]) &&
               StrictJson.RequireInteger(value["target_endpoint_count"], 0, 64) == 4 &&
               StrictJson.RequireInteger(value["active_target_endpoint_count"], 0, 64) == 4 &&
               StrictJson.RequireBoolean(value["container_binding_matched"]) &&
               StrictJson.RequireBoolean(value["runtime_topology_contract_matched"]) &&
               StrictJson.RequireBoolean(value["policy_format_volume_matched"]) &&
               StrictJson.RequireBoolean(value["identity_stable"]) &&
               StrictJson.RequireString(value["failure_reason"], 64) == "none";
    }

    private static void ValidateAudioPublicDetails(
        JsonElement element,
        TrialDefinition trial,
        bool pass)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "mode",
            "seconds",
            "requested_seconds",
            "streaming",
            "cases");
        if (StrictJson.RequireString(value["mode"], 16) != trial.Mode ||
            StrictJson.RequireInteger(value["seconds"], 3, 1_800) != trial.Seconds ||
            StrictJson.RequireInteger(value["requested_seconds"], 3, 1_800) != trial.Seconds ||
            !StrictJson.RequireBoolean(value["streaming"]) ||
            value["cases"].ValueKind != JsonValueKind.Array ||
            value["cases"].GetArrayLength() != 1)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> trialCase = StrictJson.RequireObject(
            value["cases"][0],
            AudioCaseFieldNames);
        long expectedFrames = checked((long)trial.Seconds * 48_000L);
        int requiredWindowCount = checked(trial.Seconds / 10);
        bool identity = StrictJson.RequireString(trialCase["test_case"], 16) == trial.Case &&
                        StrictJson.RequireString(trialCase["mode"], 16) == trial.Mode &&
                        StrictJson.RequireInteger(trialCase["seconds"], 3, 1_800) == trial.Seconds &&
                        StrictJson.RequireInteger(trialCase["requested_seconds"], 3, 1_800) == trial.Seconds &&
                        StrictJson.RequireBoolean(trialCase["streaming"]);
        bool clocks = StrictJson.RequireString(trialCase["system_monotonic_clock"], 64) ==
                          "Stopwatch.GetTimestamp" &&
                      StrictJson.RequireString(trialCase["unbiased_clock"], 64) ==
                          "QueryUnbiasedInterruptTime" &&
                      RequireFiniteNumber(trialCase["system_monotonic_elapsed_seconds"]) >= trial.Seconds &&
                      RequireFiniteNumber(trialCase["unbiased_elapsed_seconds"]) >= trial.Seconds;
        long expected = RequireInt64(trialCase["expected_frames"], 1, long.MaxValue);
        long processed = RequireInt64(trialCase["processed_frames"], 0, long.MaxValue);
        int windows = StrictJson.RequireInteger(trialCase["window_count"], 0, int.MaxValue);
        int expectedWindows = StrictJson.RequireInteger(trialCase["expected_window_count"], 1, int.MaxValue);
        bool frames = expected == expectedFrames && processed == expectedFrames &&
                      windows == requiredWindowCount && expectedWindows == requiredWindowCount &&
                      ValidateActiveFrame(trialCase["cable_a_playback_payload_frames_supplied"],
                          trial.Case is "a" or "simultaneous", expectedFrames) &&
                      ValidateActiveFrame(trialCase["cable_b_playback_payload_frames_supplied"],
                          trial.Case is "b" or "simultaneous", expectedFrames) &&
                      ValidateActiveFrame(trialCase["cable_a_capture_processed_frames"],
                          trial.Case is "a" or "simultaneous", expectedFrames) &&
                      ValidateActiveFrame(trialCase["cable_b_capture_processed_frames"],
                          trial.Case is "b" or "simultaneous", expectedFrames);
        long retainedLimit = RequireInt64(
            trialCase["retained_pcm_limit_bytes"],
            1,
            RetainedPcmLimitBytes);
        bool memory = retainedLimit == RetainedPcmLimitBytes &&
                      RequireInt64(trialCase["bounded_peak_retained_pcm_bytes"], 0, retainedLimit) <= retainedLimit &&
                      RequireInt64(
                          trialCase["configured_case_retained_pcm_upper_bound_bytes"],
                          0,
                          retainedLimit) == ConfiguredCaseRetainedPcmUpperBoundBytes &&
                      RequireInt64(
                          trialCase["configured_queue_metadata_upper_bound_bytes"],
                          0,
                          retainedLimit) == ConfiguredQueueMetadataUpperBoundBytes &&
                      RequireInt64(
                          trialCase["configured_case_retained_upper_bound_bytes"],
                          0,
                          retainedLimit) == ConfiguredCaseRetainedUpperBoundBytes;
        bool profileAndTone = ValidateSignalProfileAndTone(trialCase, trial);
        bool cableEvidence = ValidateCableEvidence(trialCase, trial);
        bool accepted = identity && clocks && frames && memory && profileAndTone && cableEvidence &&
                        StrictJson.RequireBoolean(trialCase["playback_complete"]) &&
                        StrictJson.RequireBoolean(trialCase["duration_requirement_met"]) &&
                        !StrictJson.RequireBoolean(trialCase["sleep_gap_detected"]) &&
                        StrictJson.RequireBoolean(trialCase["capture_complete"]) &&
                        StrictJson.RequireBoolean(trialCase["integrity_pass"]) &&
                        StrictJson.RequireBoolean(trialCase["isolation_pass"]);
        if (pass && !accepted)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
    }

    private static bool ValidateSignalProfileAndTone(
        Dictionary<string, JsonElement> value,
        TrialDefinition trial)
    {
        bool simultaneous = trial.Case == "simultaneous";
        string profile = StrictJson.RequireString(value["signal_profile"], 64);
        int blockFrames = StrictJson.RequireInteger(value["tone_block_frames"], 0, 4_800);
        int expectedBlocks = StrictJson.RequireInteger(
            value["expected_opposite_block_count"],
            0,
            18_000);
        int evaluatedA = StrictJson.RequireInteger(
            value["cable_a_opposite_blocks_evaluated"],
            0,
            18_000);
        int evaluatedB = StrictJson.RequireInteger(
            value["cable_b_opposite_blocks_evaluated"],
            0,
            18_000);
        int validA = StrictJson.RequireInteger(
            value["cable_a_tone_valid_blocks"],
            0,
            18_000);
        int validB = StrictJson.RequireInteger(
            value["cable_b_tone_valid_blocks"],
            0,
            18_000);
        bool clippingA = StrictJson.RequireBoolean(value["cable_a_tone_clipping_detected"]);
        bool clippingB = StrictJson.RequireBoolean(value["cable_b_tone_clipping_detected"]);
        bool lengthA = StrictJson.RequireBoolean(value["cable_a_tone_block_length_mismatch"]);
        bool lengthB = StrictJson.RequireBoolean(value["cable_b_tone_block_length_mismatch"]);
        bool nonfiniteA = StrictJson.RequireBoolean(value["cable_a_tone_nonfinite_detected"]);
        bool nonfiniteB = StrictJson.RequireBoolean(value["cable_b_tone_nonfinite_detected"]);

        JsonElement[] nullableDesign =
        [
            value["isolation_model"],
            value["isolation_model_exclusions"],
            value["opposite_coefficient_semantics"],
            value["tone_sample_rate_hz"],
            value["tone_cable_a_bin"],
            value["tone_cable_b_bin"],
            value["tone_amplitude"],
            value["tone_lookup_sha256"],
            value["tone_lookup_hash_valid"],
            value["tone_gain_1_005_headroom_valid"],
            value["tone_design_valid"],
            value["tone_gram_condition_number"],
            value["tone_maximum_design_coherence"],
            value["tone_assumed_conversion_error_per_sample"],
            value["tone_source_coefficient_relative_bias_upper_bound"],
            value["tone_assumed_maximum_residual"],
            value["tone_assumed_residual_rms"],
            value["tone_residual_projection_maximum_amplification"],
            value["cable_a_tone_model_valid"],
            value["cable_b_tone_model_valid"],
            value["cable_a_tone_conversion_vector_upper_bound"],
            value["cable_b_tone_conversion_vector_upper_bound"],
            value["cable_a_tone_maximum_observed_frobenius_norm"],
            value["cable_b_tone_maximum_observed_frobenius_norm"],
            value["cable_a_tone_maximum_upper_frobenius_norm"],
            value["cable_b_tone_maximum_upper_frobenius_norm"],
            value["cable_a_tone_maximum_observed_residual"],
            value["cable_b_tone_maximum_observed_residual"],
            value["cable_a_tone_maximum_residual_rms"],
            value["cable_b_tone_maximum_residual_rms"],
        ];
        if (!simultaneous)
        {
            return profile == "independent_stereo_prbs" &&
                   blockFrames == 0 &&
                   expectedBlocks == 0 && evaluatedA == 0 && evaluatedB == 0 &&
                   validA == 0 && validB == 0 &&
                   !clippingA && !clippingB && !lengthA && !lengthB &&
                   !nonfiniteA && !nonfiniteB &&
                   nullableDesign.All(static element => element.ValueKind == JsonValueKind.Null);
        }

        string model = StrictJson.RequireString(value["isolation_model"], 64);
        string exclusions = StrictJson.RequireString(value["isolation_model_exclusions"], 64);
        string semantics = StrictJson.RequireString(value["opposite_coefficient_semantics"], 64);
        int sampleRate = RequireNullableInteger(value["tone_sample_rate_hz"], 1, 192_000) ?? 0;
        int cableABin = RequireNullableInteger(value["tone_cable_a_bin"], 1, 4_799) ?? 0;
        int cableBBin = RequireNullableInteger(value["tone_cable_b_bin"], 1, 4_799) ?? 0;
        int amplitude = RequireNullableInteger(value["tone_amplitude"], 1, short.MaxValue) ?? 0;
        string lookup = value["tone_lookup_sha256"].ValueKind == JsonValueKind.String
            ? StrictJson.RequireString(value["tone_lookup_sha256"], 64)
            : string.Empty;
        bool? lookupValid = RequireNullableBoolean(value["tone_lookup_hash_valid"]);
        bool? headroomValid = RequireNullableBoolean(value["tone_gain_1_005_headroom_valid"]);
        bool? designValid = RequireNullableBoolean(value["tone_design_valid"]);
        bool? modelA = RequireNullableBoolean(value["cable_a_tone_model_valid"]);
        bool? modelB = RequireNullableBoolean(value["cable_b_tone_model_valid"]);
        double? gram = RequireNullableFiniteNumber(value["tone_gram_condition_number"]);
        double? coherence = RequireNullableFiniteNumber(value["tone_maximum_design_coherence"]);
        double? conversionError = RequireNullableFiniteNumber(
            value["tone_assumed_conversion_error_per_sample"]);
        double? sourceBias = RequireNullableFiniteNumber(
            value["tone_source_coefficient_relative_bias_upper_bound"]);
        double? assumedMaximumResidual = RequireNullableFiniteNumber(
            value["tone_assumed_maximum_residual"]);
        double? assumedResidualRms = RequireNullableFiniteNumber(
            value["tone_assumed_residual_rms"]);
        double? projection = RequireNullableFiniteNumber(
            value["tone_residual_projection_maximum_amplification"]);
        double? conversionA = RequireNullableFiniteNumber(
            value["cable_a_tone_conversion_vector_upper_bound"]);
        double? conversionB = RequireNullableFiniteNumber(
            value["cable_b_tone_conversion_vector_upper_bound"]);
        double? observedFrobeniusA = RequireNullableFiniteNumber(
            value["cable_a_tone_maximum_observed_frobenius_norm"]);
        double? observedFrobeniusB = RequireNullableFiniteNumber(
            value["cable_b_tone_maximum_observed_frobenius_norm"]);
        double? upperFrobeniusA = RequireNullableFiniteNumber(
            value["cable_a_tone_maximum_upper_frobenius_norm"]);
        double? upperFrobeniusB = RequireNullableFiniteNumber(
            value["cable_b_tone_maximum_upper_frobenius_norm"]);
        double? observedResidualA = RequireNullableFiniteNumber(
            value["cable_a_tone_maximum_observed_residual"]);
        double? observedResidualB = RequireNullableFiniteNumber(
            value["cable_b_tone_maximum_observed_residual"]);
        double? residualRmsA = RequireNullableFiniteNumber(
            value["cable_a_tone_maximum_residual_rms"]);
        double? residualRmsB = RequireNullableFiniteNumber(
            value["cable_b_tone_maximum_residual_rms"]);
        int requiredBlocks = checked(trial.Seconds * 10);
        return profile == "quadrature_tone_dft_v1" &&
               model == "real_static_2x2_common_delay_bounded_int16_v1" &&
               exclusions == "nonlinear_frequency_conversion_and_fir_out_of_scope" &&
               semantics == "maximum_100ms_block_frobenius_upper_bound" &&
               sampleRate == 48_000 && blockFrames == 4_800 &&
               cableABin == 97 && cableBBin == 211 && amplitude == 24_000 &&
               lookup == ToneLookupSha256 && lookupValid == true &&
               headroomValid == true && designValid == true &&
               gram is > 0 && coherence is >= 0 and <= 1 &&
               conversionError == 0.5 && sourceBias is >= 0 &&
               assumedMaximumResidual is >= 0 && assumedResidualRms is >= 0 &&
               projection is >= 0 &&
               expectedBlocks == requiredBlocks && evaluatedA == requiredBlocks &&
               evaluatedB == requiredBlocks && validA == requiredBlocks &&
               validB == requiredBlocks && modelA == true && modelB == true &&
               conversionA is >= 0 && conversionB is >= 0 &&
               observedFrobeniusA is >= 0 && observedFrobeniusB is >= 0 &&
               upperFrobeniusA is >= 0 and <= 0.0001 &&
               upperFrobeniusB is >= 0 and <= 0.0001 &&
               observedFrobeniusA <= upperFrobeniusA &&
               observedFrobeniusB <= upperFrobeniusB &&
               observedResidualA is >= 0 && observedResidualB is >= 0 &&
               residualRmsA is >= 0 && residualRmsB is >= 0 &&
               observedResidualA <= assumedMaximumResidual &&
               observedResidualB <= assumedMaximumResidual &&
               residualRmsA <= assumedResidualRms && residualRmsB <= assumedResidualRms &&
               !clippingA && !clippingB && !lengthA && !lengthB &&
               !nonfiniteA && !nonfiniteB;
    }

    private static bool ValidateCableEvidence(
        Dictionary<string, JsonElement> value,
        TrialDefinition trial)
    {
        bool activeA = trial.Case is "a" or "simultaneous";
        bool activeB = trial.Case is "b" or "simultaneous";
        bool metricA = ValidateSignalMetric(value["cable_a"], activeA, trial.Mode, out int? driftA);
        bool metricB = ValidateSignalMetric(value["cable_b"], activeB, trial.Mode, out int? driftB);
        bool guardA = ValidateGuardEvidence(value["cable_a_guard_silence"], activeA);
        bool guardB = ValidateGuardEvidence(value["cable_b_guard_silence"], activeB);
        bool tailA = ValidateTailEvidence(value["cable_a_tail_dynamics"], activeA);
        bool tailB = ValidateTailEvidence(value["cable_b_tail_dynamics"], activeB);
        bool lagA = ValidateLagEvidence(
            value["cable_a_minimum_window_lag_frames"],
            value["cable_a_maximum_window_lag_frames"],
            activeA,
            trial.Mode,
            driftA);
        bool lagB = ValidateLagEvidence(
            value["cable_b_minimum_window_lag_frames"],
            value["cable_b_maximum_window_lag_frames"],
            activeB,
            trial.Mode,
            driftB);
        bool simultaneous = trial.Case == "simultaneous";
        bool opposite = ValidateOppositeCoefficient(
                            value["cable_a_opposite_coefficient"], simultaneous) &&
                        ValidateOppositeCoefficient(
                            value["cable_b_opposite_coefficient"], simultaneous) &&
                        ValidateOppositeCoefficient(
                            value["cable_a_maximum_window_opposite_coefficient"], simultaneous) &&
                        ValidateOppositeCoefficient(
                            value["cable_b_maximum_window_opposite_coefficient"], simultaneous);
        bool silenceA = ValidateSilenceEvidence(
            value["silent_cable_a_peak"],
            value["silent_cable_a_rms_dbfs"],
            trial.Case == "b");
        bool silenceB = ValidateSilenceEvidence(
            value["silent_cable_b_peak"],
            value["silent_cable_b_rms_dbfs"],
            trial.Case == "a");
        return metricA && metricB && guardA && guardB && tailA && tailB &&
               lagA && lagB && opposite && silenceA && silenceB;
    }

    private static bool ValidateSignalMetric(
        JsonElement element,
        bool active,
        string mode,
        out int? maximumLagDrift)
    {
        maximumLagDrift = null;
        if (!active)
        {
            return element.ValueKind == JsonValueKind.Null;
        }
        if (element.ValueKind == JsonValueKind.Null)
        {
            return false;
        }

        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "marker_found",
            "exact_bytes",
            "correlation",
            "minimum_window_correlation",
            "minimum_window_snr_db",
            "gain",
            "rmse",
            "snr_db",
            "maximum_lag_drift_frames");
        bool marker = StrictJson.RequireBoolean(value["marker_found"]);
        bool exact = StrictJson.RequireBoolean(value["exact_bytes"]);
        double? correlation = RequireNullableFiniteNumber(value["correlation"]);
        double? minimumCorrelation = RequireNullableFiniteNumber(
            value["minimum_window_correlation"]);
        double? minimumSnr = RequireNullableFiniteNumber(value["minimum_window_snr_db"]);
        double? gain = RequireNullableFiniteNumber(value["gain"]);
        double? rmse = RequireNullableFiniteNumber(value["rmse"]);
        double? snr = RequireNullableFiniteNumber(value["snr_db"]);
        maximumLagDrift = StrictJson.RequireInteger(
            value["maximum_lag_drift_frames"],
            0,
            8);
        if (correlation is null || minimumCorrelation is null || minimumSnr is null ||
            gain is null || rmse is null || snr is null)
        {
            return false;
        }

        return mode == "exclusive"
            ? marker && exact && correlation == 1 && gain == 1 && rmse == 0 &&
              maximumLagDrift <= 1
            : marker && correlation >= 0.999 && minimumCorrelation >= 0.999 &&
              minimumSnr >= 60 && gain is >= 0.995 and <= 1.005 && snr >= 60 &&
              maximumLagDrift <= 2;
    }

    private static bool ValidateGuardEvidence(JsonElement element, bool active)
    {
        if (!active)
        {
            return element.ValueKind == JsonValueKind.Null;
        }
        if (element.ValueKind == JsonValueKind.Null)
        {
            return false;
        }

        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "sufficient_duration",
            "peak",
            "leading_peak",
            "trailing_peak",
            "leading_rms_dbfs",
            "trailing_rms_dbfs");
        bool sufficient = StrictJson.RequireBoolean(value["sufficient_duration"]);
        int peak = StrictJson.RequireInteger(value["peak"], 0, 32_768);
        int leadingPeak = StrictJson.RequireInteger(value["leading_peak"], 0, 32_768);
        int trailingPeak = StrictJson.RequireInteger(value["trailing_peak"], 0, 32_768);
        double? leadingRms = RequireNullableFiniteNumber(value["leading_rms_dbfs"]);
        double? trailingRms = RequireNullableFiniteNumber(value["trailing_rms_dbfs"]);
        return sufficient && peak == Math.Max(leadingPeak, trailingPeak) && peak <= 1 &&
               IsSilentRms(leadingRms) && IsSilentRms(trailingRms);
    }

    private static bool ValidateTailEvidence(JsonElement element, bool active)
    {
        if (!active)
        {
            return element.ValueKind == JsonValueKind.Null;
        }
        if (element.ValueKind == JsonValueKind.Null)
        {
            return false;
        }

        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "sufficient_duration",
            "window_count",
            "peak",
            "maximum_window_rms_dbfs",
            "first_active_window",
            "early_rms_dbfs",
            "late_rms_dbfs",
            "growth_db",
            "slope_db_per_second",
            "nondecreasing_fraction",
            "maximum_self_correlation",
            "amplification_detected",
            "pass");
        bool sufficient = StrictJson.RequireBoolean(value["sufficient_duration"]);
        int windows = StrictJson.RequireInteger(value["window_count"], 0, 10);
        int peak = StrictJson.RequireInteger(value["peak"], 0, 32_768);
        double? maximumRms = RequireNullableFiniteNumber(value["maximum_window_rms_dbfs"]);
        _ = StrictJson.RequireInteger(value["first_active_window"], -1, 10);
        _ = RequireNullableFiniteNumber(value["early_rms_dbfs"]);
        _ = RequireNullableFiniteNumber(value["late_rms_dbfs"]);
        _ = RequireNullableFiniteNumber(value["growth_db"]);
        _ = RequireNullableFiniteNumber(value["slope_db_per_second"]);
        double? nondecreasing = RequireNullableFiniteNumber(value["nondecreasing_fraction"]);
        double? selfCorrelation = RequireNullableFiniteNumber(value["maximum_self_correlation"]);
        bool amplification = StrictJson.RequireBoolean(value["amplification_detected"]);
        bool reportedPass = StrictJson.RequireBoolean(value["pass"]);
        return sufficient && windows >= 6 && peak <= 1 && IsSilentRms(maximumRms) &&
               nondecreasing is null or >= 0 and <= 1 &&
               selfCorrelation is null or >= -1 and <= 1 &&
               !amplification && reportedPass;
    }

    private static bool ValidateLagEvidence(
        JsonElement minimumElement,
        JsonElement maximumElement,
        bool active,
        string mode,
        int? reportedDrift)
    {
        if (!active)
        {
            return minimumElement.ValueKind == JsonValueKind.Null &&
                   maximumElement.ValueKind == JsonValueKind.Null &&
                   reportedDrift is null;
        }
        int? minimum = RequireNullableInteger(minimumElement, -4, 4);
        int? maximum = RequireNullableInteger(maximumElement, -4, 4);
        if (minimum is null || maximum is null || reportedDrift is null || maximum < minimum)
        {
            return false;
        }
        int drift = maximum.Value - minimum.Value;
        return mode == "exclusive"
            ? minimum == 0 && maximum == 0 && reportedDrift == 0
            : drift <= 2 && reportedDrift == drift;
    }

    private static bool ValidateOppositeCoefficient(JsonElement element, bool expected)
    {
        if (!expected)
        {
            return element.ValueKind == JsonValueKind.Null;
        }
        double? value = RequireNullableFiniteNumber(element);
        return value is not null && Math.Abs(value.Value) <= 0.0001;
    }

    private static bool ValidateSilenceEvidence(
        JsonElement peakElement,
        JsonElement rmsElement,
        bool expected)
    {
        if (!expected)
        {
            return peakElement.ValueKind == JsonValueKind.Null &&
                   rmsElement.ValueKind == JsonValueKind.Null;
        }
        int? peak = RequireNullableInteger(peakElement, 0, 32_768);
        double? rms = RequireNullableFiniteNumber(rmsElement);
        return peak is not null && peak <= 1 && IsSilentRms(rms);
    }

    private static bool IsSilentRms(double? value) => value is null or <= -100;

    private static void ValidateObserverPublicReady(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schemaVersion",
            "kind",
            "status",
            "scope");
        if (StrictJson.RequireInteger(value["schemaVersion"], 1, 1) != 1 ||
            StrictJson.RequireString(value["kind"], 64) != "default-endpoint-observer-ready" ||
            StrictJson.RequireString(value["status"], 8) != "READY" ||
            StrictJson.RequireString(value["scope"], 64) !=
                "read-only-default-endpoint-observer-component")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
    }

    private static void ValidateObserverPublicSummary(
        JsonElement element,
        string status,
        int exitCode,
        bool pass)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schemaVersion",
            "kind",
            "decision",
            "exitCode",
            "scope",
            "collector",
            "summary",
            "checks",
            "limitations");
        string decision = StrictJson.RequireString(value["decision"], 16);
        int embeddedExit = StrictJson.RequireInteger(value["exitCode"], 0, 3);
        int expectedExit = decision switch
        {
            "PASS" => 0,
            "INVALID" => 1,
            "NOT_PROVEN" => 2,
            "FAIL" => 3,
            _ => throw new ReceiptException(Reason.TransitionRejected),
        };
        if (StrictJson.RequireInteger(value["schemaVersion"], 1, 1) != 1 ||
            StrictJson.RequireString(value["kind"], 64) !=
                "default-endpoint-observer-public-summary" ||
            decision != status ||
            embeddedExit != exitCode ||
            embeddedExit != expectedExit ||
            StrictJson.RequireString(value["scope"], 64) !=
                "read-only-default-endpoint-observer-component" ||
            pass != (decision == "PASS" && exitCode == 0))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> collector = StrictJson.RequireObject(
            value["collector"],
            "id",
            "version",
            "api");
        if (StrictJson.RequireString(collector["id"], 96) !=
                "meeting-copilot/windows-default-endpoint-observer" ||
            StrictJson.RequireString(collector["version"], 16) != "1.0.0" ||
            StrictJson.RequireString(collector["api"], 64) != "Core Audio IMMNotificationClient")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> summary = StrictJson.RequireObject(
            value["summary"],
            "durationRequirementMet",
            "heartbeatCoverage",
            "defaultEndpointInstabilityObserved",
            "otherDeviceEventsObserved",
            "initialAndFinalDefaultsMatched",
            "gracefulStop");
        if (pass &&
            (!StrictJson.RequireBoolean(summary["durationRequirementMet"]) ||
             StrictJson.RequireString(summary["heartbeatCoverage"], 16) != "FULL" ||
             StrictJson.RequireBoolean(summary["defaultEndpointInstabilityObserved"]) ||
             summary["initialAndFinalDefaultsMatched"].ValueKind != JsonValueKind.True ||
             !StrictJson.RequireBoolean(summary["gracefulStop"])))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        _ = StrictJson.RequireBoolean(summary["otherDeviceEventsObserved"]);

        if (value["checks"].ValueKind != JsonValueKind.Array || value["checks"].GetArrayLength() != 3)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        string[] ids = ["continuous-heartbeat", "default-endpoint-stability", "graceful-observer-stop"];
        string[] details =
        [
            "Heartbeat coverage is evaluated from the private monotonic event chain.",
            "Default endpoint stability combines callbacks, periodic comparisons, and final comparison.",
            "A graceful stop requires callback unregistration and COM cleanup.",
        ];
        for (int index = 0; index < ids.Length; index++)
        {
            Dictionary<string, JsonElement> check = StrictJson.RequireObject(
                value["checks"][index],
                "id",
                "status",
                "detail");
            string checkStatus = StrictJson.RequireString(check["status"], 16);
            if (StrictJson.RequireString(check["id"], 64) != ids[index] ||
                StrictJson.RequireString(check["detail"], 128) != details[index] ||
                (pass && checkStatus != "PASS"))
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }
        }

        string[] limitations =
        [
            "PASS applies only to the read-only Core Audio default-endpoint observer component.",
            "This component does not prove Windows 11 x64, audio routing, browser device selection, signal delivery, meeting continuity, or the absence of recording.",
            "The observer reads endpoint identifiers and notifications in private process memory but does not capture audio.",
        ];
        if (value["limitations"].ValueKind != JsonValueKind.Array ||
            value["limitations"].GetArrayLength() != limitations.Length)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        for (int index = 0; index < limitations.Length; index++)
        {
            if (StrictJson.RequireString(value["limitations"][index], 256) != limitations[index])
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }
        }
    }

    private static void ValidateCountVector(JsonElement element)
    {
        Dictionary<string, JsonElement> flows = StrictJson.RequireObject(element, "Render", "Capture");
        foreach (string flow in new[] { "Render", "Capture" })
        {
            Dictionary<string, JsonElement> counts = StrictJson.RequireObject(
                flows[flow],
                "Active",
                "Disabled",
                "NotPresent",
                "Unplugged",
                "Total");
            int total = StrictJson.RequireInteger(counts["Total"], 0, 4_096);
            int sum = StrictJson.RequireInteger(counts["Active"], 0, 4_096) +
                      StrictJson.RequireInteger(counts["Disabled"], 0, 4_096) +
                      StrictJson.RequireInteger(counts["NotPresent"], 0, 4_096) +
                      StrictJson.RequireInteger(counts["Unplugged"], 0, 4_096);
            if (sum != total)
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }
        }
    }

    private static void RequireExactHashMap(
        JsonElement element,
        IReadOnlyDictionary<string, string> expected)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            expected.Keys.ToArray());
        foreach ((string name, string expectedHash) in expected)
        {
            if (ManifestInput.RequireSha256(value[name]) != expectedHash)
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }
        }
    }

    private static string CanonicalObjectSha256(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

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

    private static bool CanonicalElementsEqual(JsonElement first, JsonElement second)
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

    private static string RequireWireSha256(JsonElement element)
    {
        string value = StrictJson.RequireString(element, 64);
        if (!ContractPatterns.IsWireSha256(value))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return value.ToLowerInvariant();
    }

    private static string? RequireNullableSha256(JsonElement element) =>
        element.ValueKind == JsonValueKind.Null
            ? null
            : ManifestInput.RequireSha256(element);

    private static string HashUtf8(string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        try
        {
            return StrictJson.Sha256Hex(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static string ExpectedDeviceInstanceId(string runId) =>
        "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
        runId.Replace("-", string.Empty, StringComparison.Ordinal).ToUpperInvariant();

    private string ExpectedCertificateKeyContainerName() =>
        BindingDigests.CertificateKeyContainerName(Manifest.RunId);

    private static long RequireInt64(JsonElement element, long minimum, long maximum)
    {
        if (!element.TryGetInt64(out long value) || value < minimum || value > maximum)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return value;
    }

    private static int? RequireNullableInteger(JsonElement element, int minimum, int maximum)
    {
        if (element.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        return StrictJson.RequireInteger(element, minimum, maximum);
    }

    private static bool? RequireNullableBoolean(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        return StrictJson.RequireBoolean(element);
    }

    private static double? RequireNullableFiniteNumber(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        return RequireFiniteNumber(element);
    }

    private static double RequireFiniteNumber(JsonElement element)
    {
        if (!element.TryGetDouble(out double value) || !double.IsFinite(value))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        return value;
    }

    private static bool ValidateActiveFrame(JsonElement element, bool active, long expected)
    {
        if (!active)
        {
            return element.ValueKind == JsonValueKind.Null;
        }

        return RequireInt64(element, 0, long.MaxValue) == expected;
    }

    private void ApplyAbort(JsonElement payload)
    {
        if (Aborted || Sealed || FinalRestorationRecorded)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            payload,
            "reasonCode",
            "evidenceSha256");
        string reason = StrictJson.RequireString(value["reasonCode"], 32);
        if (reason is not (
            "external-failure" or
            "receipt-failure" or
            "guard-failure" or
            "operator-stop"))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        _ = ManifestInput.RequireSha256(value["evidenceSha256"]);
        Aborted = true;
        Phase = ForwardPhase.Rollback;
    }

    private void ApplyRollbackAttempt(JsonElement payload)
    {
        if (Phase != ForwardPhase.Rollback || FinalRestorationRecorded ||
            _requiredSecurityReadbacks.Count != 0 ||
            (_pendingRollbackInverses.Count != 0 &&
             !(_pendingRollbackInverses.Count == 1 &&
               _pendingRollbackInverses[0] == "restore-testsigning")))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        string? expectedInverse = RollbackOrder.FirstOrDefault(inverse =>
        {
            string forward = ContractConstants.MutationPairs.Single(pair => pair.Inverse == inverse).Forward;
            return _activeMutations.Contains(forward) && !_rollbackAttempted.Contains(inverse);
        });
        if (expectedInverse is null)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        (string forward, string inverse) = ContractConstants.MutationPairs.Single(pair => pair.Inverse == expectedInverse);
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            payload,
            "forwardId",
            "inverseId",
            "selectorSha256",
            "evidenceSha256");
        RequireExactMutation(value, forward, inverse);
        if (!_mutationSelectorSha256.TryGetValue(forward, out string? selectorSha256) ||
            ManifestInput.RequireSha256(value["selectorSha256"]) != selectorSha256)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        _ = ManifestInput.RequireSha256(value["evidenceSha256"]);
        if (!_rollbackAttempted.Add(inverse))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        if (_pendingRollbackInverses.Count == 1 && inverse != "enable-secure-boot")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        _pendingRollbackInverses.Add(inverse);
    }

    private void ApplyRollbackResult(JsonElement payload)
    {
        if (Phase != ForwardPhase.Rollback || FinalRestorationRecorded ||
            _pendingRollbackInverses.Count == 0)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        (string forward, string inverse) = ContractConstants.MutationPairs.Single(
            pair => pair.Inverse == _pendingRollbackInverses[0]);
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            payload,
            "forwardId",
            "inverseId",
            "selectorSha256",
            "actionExitCode",
            "rebootRequired",
            "readbackSha256",
            "outcome");
        RequireExactMutation(value, forward, inverse);
        if (!_mutationSelectorSha256.TryGetValue(forward, out string? selectorSha256) ||
            ManifestInput.RequireSha256(value["selectorSha256"]) != selectorSha256)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        int? exitCode = value["actionExitCode"].ValueKind == JsonValueKind.Null
            ? null
            : StrictJson.RequireInteger(value["actionExitCode"], 0, 65_535);
        bool rebootRequired = StrictJson.RequireBoolean(value["rebootRequired"]);
        _ = ManifestInput.RequireSha256(value["readbackSha256"]);
        string outcome = StrictJson.RequireString(value["outcome"], 32);
        bool reconciled = outcome == "reconciled" && !rebootRequired && exitCode is null or 0;
        bool reboot = outcome == "reboot-pending" && rebootRequired &&
            ((inverse == "restore-testsigning" && exitCode == 0) ||
             (inverse == "enable-secure-boot" && exitCode is null));
        bool failed = outcome == "failed" && !rebootRequired && exitCode is > 0 and not 3010;
        bool unresolvedOrdinaryTarget = outcome == "unresolved" &&
            inverse is "remove-root-device" or
                "delete-driver-package" or
                "remove-test-certificate";
        if (!reconciled && !reboot && !failed && !unresolvedOrdinaryTarget)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        _pendingRollbackInverses.RemoveAt(0);
        if (failed || unresolvedOrdinaryTarget)
        {
            FailureRecorded = true;
            _rollbackEvidenceFailed = true;
            return;
        }

        string? securityPhase = inverse switch
        {
            "restore-testsigning" => "testsigning-restored",
            "enable-secure-boot" => "secure-boot-on",
            "resume-bitlocker" => "bitlocker-on",
            _ => null,
        };
        if (securityPhase is null)
        {
            if (!reconciled)
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }
            _activeMutations.Remove(forward);
        }
        else
        {
            if ((inverse is "restore-testsigning" or "enable-secure-boot") != reboot ||
                (inverse == "resume-bitlocker" && !reconciled))
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }
            _requiredSecurityReadbacks.Add(securityPhase);
            _requiredSecurityForwards.Add(forward);
        }
    }

    private void ApplyRollbackUnavailable(JsonElement payload)
    {
        if (Phase != ForwardPhase.Rollback || FinalRestorationRecorded ||
            _requiredSecurityReadbacks.Count != 0)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        string? expectedInverse = _pendingRollbackInverses.FirstOrDefault() ?? RollbackOrder.FirstOrDefault(inverse =>
        {
            string forward = ContractConstants.MutationPairs.Single(pair => pair.Inverse == inverse).Forward;
            return _activeMutations.Contains(forward) && !_rollbackAttempted.Contains(inverse);
        });
        if (expectedInverse is null)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        (string forward, string inverse) = ContractConstants.MutationPairs.Single(
            pair => pair.Inverse == expectedInverse);
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            payload,
            "forwardId",
            "inverseId",
            "reasonCode",
            "evidenceSha256");
        RequireExactMutation(value, forward, inverse);
        string reason = StrictJson.RequireString(value["reasonCode"], 32);
        bool pending = _pendingRollbackInverses.FirstOrDefault() == inverse;
        if (reason is not (
                "selector-not-recoverable" or
                "selector-ambiguous" or
                "attempt-outcome-ambiguous") ||
            (pending && reason != "attempt-outcome-ambiguous") ||
            (!pending && _mutationSelectorSha256.ContainsKey(forward)))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        _ = ManifestInput.RequireSha256(value["evidenceSha256"]);
        if (!pending && !_rollbackAttempted.Add(inverse))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        if (pending)
        {
            _pendingRollbackInverses.RemoveAt(0);
        }
        _rollbackEvidenceFailed = true;
        FailureRecorded = true;
    }

    private void ApplyRequiredRollbackReadback(string kind, JsonElement payload)
    {
        if (kind != "security-readback")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        SecurityReadbackValidation pass;
        try
        {
            pass = ManifestV2.ValidateSecurityReadback(
                payload,
                _requiredSecurityReadbacks[0],
                Manifest.SecurityBaseline,
                Manifest.ApprovedPinSetSha256);
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        string forward = _requiredSecurityForwards[0];
        string expectedPhase = _requiredSecurityReadbacks[0];
        _requiredSecurityReadbacks.RemoveAt(0);
        _requiredSecurityForwards.RemoveAt(0);
        bool semanticPass = pass.Passed &&
            SecurityVolumeIdentityMatches(pass.BitLockerVolumeIdentitySha256) &&
            SecurityBootTransitionMatches(expectedPhase, pass.BootIdentitySha256);
        _lastSecurityBootIdentitySha256 = pass.BootIdentitySha256;
        _lastSecurityPhase = expectedPhase;
        if (!semanticPass)
        {
            FailureRecorded = true;
            _rollbackEvidenceFailed = true;
        }
        else
        {
            _securityBitLockerVolumeIdentitySha256 =
                pass.BitLockerVolumeIdentitySha256;
            _activeMutations.Remove(forward);
        }
    }

    private void ApplyPendingRollbackReconciliation(string kind, JsonElement payload)
    {
        if (kind != "security-readback" || _pendingRollbackInverses.Count == 0)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        (string forward, string inverse) = ContractConstants.MutationPairs.Single(
            pair => pair.Inverse == _pendingRollbackInverses[0]);
        string expectedPhase = inverse switch
        {
            "restore-testsigning" => "testsigning-restored",
            "enable-secure-boot" => "secure-boot-on",
            "resume-bitlocker" => "bitlocker-on",
            _ => throw new ReceiptException(Reason.TransitionRejected),
        };
        SecurityReadbackValidation pass;
        try
        {
            pass = ManifestV2.ValidateSecurityReadback(
                payload,
                expectedPhase,
                Manifest.SecurityBaseline,
                Manifest.ApprovedPinSetSha256);
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        if (!pass.Passed ||
            !SecurityVolumeIdentityMatches(pass.BitLockerVolumeIdentitySha256) ||
            !SecurityBootTransitionMatches(expectedPhase, pass.BootIdentitySha256))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        _activeMutations.Remove(forward);
        _pendingRollbackInverses.RemoveAt(0);
        _lastSecurityBootIdentitySha256 = pass.BootIdentitySha256;
        _securityBitLockerVolumeIdentitySha256 =
            pass.BitLockerVolumeIdentitySha256;
        _lastSecurityPhase = expectedPhase;
    }

    private void ApplyFinalRestoration(JsonElement payload)
    {
        if (_activeMutations.Count != 0 ||
            _requiredSecurityReadbacks.Count != 0 ||
            _pendingRollbackInverses.Count != 0 ||
            _rollbackEvidenceFailed ||
            FinalRestorationRecorded)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            payload,
            "schema",
            "securityReadback",
            "bitLockerVolumeIdentitySha256",
            "audioSnapshotFirst",
            "audioSnapshotFirstExitCode",
            "audioSnapshotSecond",
            "audioSnapshotSecondExitCode",
            "sourcePinSamples",
            "ordinaryAudioSmokeEvidenceSha256",
            "ordinaryAudioSmokeEvidence");
        SecurityReadbackValidation security = ManifestV2.ValidateSecurityReadback(
            value["securityReadback"],
            "bitlocker-on",
            Manifest.SecurityBaseline,
            Manifest.ApprovedPinSetSha256);
        string smokeSha256 = ManifestV2.ValidateOrdinaryAudioSmokeEvidence(
            value["ordinaryAudioSmokeEvidence"],
            Manifest.AudioBaseline,
            Reason.TransitionRejected);
        ManifestV2.ValidateApprovedPinPair(
            value["sourcePinSamples"],
            Manifest.ApprovedPinSetSha256,
            Reason.TransitionRejected);
        string? expectedVolumeIdentitySha256 =
            ReadBitLockerVolumeIdentitySha256ForFinalRestoration();
        bool volumeIdentityMatches = expectedVolumeIdentitySha256 is null
            ? value["bitLockerVolumeIdentitySha256"].ValueKind == JsonValueKind.Null
            : value["bitLockerVolumeIdentitySha256"].ValueKind ==
                  JsonValueKind.String &&
              ManifestInput.RequireSha256(
                  value["bitLockerVolumeIdentitySha256"]) ==
                  expectedVolumeIdentitySha256;
        if (StrictJson.RequireString(value["schema"], 64) !=
                "WVAC_PROTECTED_FINAL_RESTORATION_V2" ||
            !security.Passed ||
            !SecurityVolumeIdentityMatches(
                security.BitLockerVolumeIdentitySha256) ||
            !SecurityBootTransitionMatches("bitlocker-on", security.BootIdentitySha256) ||
            !ManifestV2.FinalResidueMatches(security, Manifest.InitialResidue) ||
            !volumeIdentityMatches ||
            StrictJson.RequireInteger(value["audioSnapshotFirstExitCode"], 0, 255) != 0 ||
            StrictJson.RequireInteger(value["audioSnapshotSecondExitCode"], 0, 255) != 0 ||
            !ManifestV2.AudioSnapshotPairMatchesBaseline(
                value["audioSnapshotFirst"],
                value["audioSnapshotSecond"],
                Manifest.AudioBaseline) ||
            ManifestInput.RequireSha256(value["ordinaryAudioSmokeEvidenceSha256"]) != smokeSha256)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        _lastSecurityBootIdentitySha256 = security.BootIdentitySha256;
        _securityBitLockerVolumeIdentitySha256 =
            security.BitLockerVolumeIdentitySha256;
        _lastSecurityPhase = "bitlocker-on";
        FinalRestorationRecorded = true;
    }

    private string? ReadBitLockerVolumeIdentitySha256ForFinalRestoration()
    {
        if (!TryReadExactMutationSelector(
                "suspend-bitlocker",
                out JsonElement selector))
        {
            return null;
        }
        Dictionary<string, JsonElement> envelope = StrictJson.RequireObject(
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
        Dictionary<string, JsonElement> data = StrictJson.RequireObject(
            envelope["selectorData"],
            "volumeIdentitySha256",
            "baselineReadbackSha256",
            "baselineProtection");
        if (StrictJson.RequireString(envelope["schema"], 64) !=
                ContractConstants.RollbackSelectorSchema ||
            StrictJson.RequireString(envelope["runId"], 36) != Manifest.RunId ||
            ManifestInput.RequireSha256(envelope["manifestSha256"]) !=
                ManifestSha256 ||
            StrictJson.RequireString(envelope["forwardId"], 64) !=
                "suspend-bitlocker" ||
            StrictJson.RequireString(envelope["inverseId"], 64) !=
                "resume-bitlocker" ||
            ManifestInput.RequireSha256(envelope["targetScopeSha256"]) !=
                Manifest.TargetScopeSha256 ||
            ManifestInput.RequireSha256(
                envelope["sourceAndPackageBindingSha256"]) !=
                    BindingDigests.SourceAndPackage(Manifest) ||
            StrictJson.RequireString(envelope["selectorType"], 64) !=
                "bitlocker" ||
            ManifestInput.RequireSha256(data["baselineReadbackSha256"]) !=
                Manifest.BaselineSha256 ||
            StrictJson.RequireString(data["baselineProtection"], 8) != "On")
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        return ManifestInput.RequireSha256(data["volumeIdentitySha256"]);
    }

    private void ApplyReceiptIndex(JsonElement payload)
    {
        if (!FinalRestorationRecorded || ReceiptIndexRecorded || TrialIndex != TrialMatrix.All.Count)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            payload,
            "commonBindingSha256",
            "entries");
        if (ManifestInput.RequireSha256(value["commonBindingSha256"]) != CommonProofBindingSha256 ||
            value["entries"].ValueKind != JsonValueKind.Array ||
            value["entries"].GetArrayLength() != TrialMatrix.All.Count)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        HashSet<string> allReceiptHashes = new(StringComparer.Ordinal);
        int index = 0;
        foreach (JsonElement entry in value["entries"].EnumerateArray())
        {
            Dictionary<string, JsonElement> fields = StrictJson.RequireObject(
                entry,
                "trialId",
                "verifyReceiptSha256",
                "observerReceiptSha256");
            string verify = ManifestInput.RequireSha256(fields["verifyReceiptSha256"]);
            string observer = ManifestInput.RequireSha256(fields["observerReceiptSha256"]);
            if (StrictJson.RequireString(fields["trialId"], 64) != TrialMatrix.All[index].TrialId ||
                verify != _verifyReceiptHashes[index] ||
                observer != _observerReceiptHashes[index] ||
                !allReceiptHashes.Add(verify) ||
                !allReceiptHashes.Add(observer))
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }

            index++;
        }

        ReceiptIndexRecorded = true;
    }

    private static void RequireExactMutation(
        Dictionary<string, JsonElement> value,
        string expectedForward,
        string expectedInverse)
    {
        if (StrictJson.RequireString(value["forwardId"], 32) != expectedForward ||
            StrictJson.RequireString(value["inverseId"], 32) != expectedInverse)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
    }
}

internal static class BindingDigests
{
    internal static string CertificateRollbackScope()
    {
        JsonElement element = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_CERTIFICATE_ROLLBACK_SCOPE_V1",
            ["storeLocation"] = "LocalMachine",
            ["certificateStores"] = new[] { "TrustedPublisher", "Root", "My" },
            ["keyStorageProvider"] = "Microsoft Software Key Storage Provider",
            ["machineKey"] = true,
            ["cleanupOrder"] = new[] { "TrustedPublisher", "Root", "My", "CngKey" },
        });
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

    internal static string CertificateKeyContainerName(string runId)
    {
        if (!ContractPatterns.IsUuidV4(runId))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        return "WVAC_Test_Key_" + runId.Replace("-", string.Empty, StringComparison.Ordinal);
    }

    internal static string Utf8(string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        try
        {
            return StrictJson.Sha256Hex(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    internal static string Package(StoredManifest manifest)
    {
        JsonElement element = StrictJson.ToElement(manifest.PackageSha256);
        return StrictJson.Sha256Hex(StrictJson.Canonicalize(element));
    }

    internal static string SourceAndPackage(StoredManifest manifest)
    {
        JsonElement element = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["sourceCommit"] = manifest.SourceCommit,
            ["sourceTree"] = manifest.SourceTree,
            ["packageSha256"] = manifest.PackageSha256,
        });
        return StrictJson.Sha256Hex(StrictJson.Canonicalize(element));
    }

    internal static string Proof(
        string manifestSha256,
        string selectorSha256,
        string attestationHmacSha256,
        string audioInventorySha256,
        string countVectorSha256)
    {
        JsonElement element = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["manifestSha256"] = manifestSha256,
            ["selectorSha256"] = selectorSha256,
            ["attestationHmacSha256"] = attestationHmacSha256,
            ["audioInventorySha256"] = audioInventorySha256,
            ["countVectorSha256"] = countVectorSha256,
        });
        return StrictJson.Sha256Hex(StrictJson.Canonicalize(element));
    }
}
