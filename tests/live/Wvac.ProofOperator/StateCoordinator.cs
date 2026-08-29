using System.Text;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal interface IProofOperator
{
    FailureSafetyState ReadFailureSafetyState();

    ValueTask<OperatorPublicResult> PreapprovalReadinessAsync(
        PreapprovalReadinessRequest request,
        CancellationToken cancellationToken);

    ValueTask<OperatorPublicResult> PreflightAsync(
        PreflightRequest request,
        CancellationToken cancellationToken);

    ValueTask<OperatorPublicResult> AdvanceAsync(
        AdvanceRequest request,
        CancellationToken cancellationToken);

    ValueTask<OperatorPublicResult> StatusAsync(
        StatusRequest request,
        CancellationToken cancellationToken);
}

internal interface IApprovalAuthority
{
    ApprovalGrantV2? TryIssue(ManifestV2.ValidatedPreflightV2 validatedPreflight);
}

internal sealed class UnavailableApprovalAuthority : IApprovalAuthority
{
    internal static readonly UnavailableApprovalAuthority Instance = new();

    private UnavailableApprovalAuthority()
    {
    }

    public ApprovalGrantV2? TryIssue(
        ManifestV2.ValidatedPreflightV2 validatedPreflight)
    {
        ArgumentNullException.ThrowIfNull(validatedPreflight);
        return null;
    }
}

internal sealed class ProofOperatorService : IProofOperator
{
    private readonly ReceiptOperatorFacade _receiptAuthority;
    private readonly IPreflightEvidenceCollector _preflightCollector;
    private readonly IProofWorkflowDriver _workflowDriver;
    private readonly IEphemeralProcessSafetyReader _processSafety;
    private readonly IApprovalAuthority _approvalAuthority;
    private readonly IPreapprovalEvidenceCollector _preapprovalCollector;

    internal ProofOperatorService(
        ReceiptOperatorFacade receiptAuthority,
        IPreflightEvidenceCollector preflightCollector,
        IProofWorkflowDriver workflowDriver,
        IEphemeralProcessSafetyReader processSafety,
        IApprovalAuthority? approvalAuthority = null,
        IPreapprovalEvidenceCollector? preapprovalCollector = null)
    {
        _receiptAuthority = receiptAuthority ?? throw new ArgumentNullException(nameof(receiptAuthority));
        _preflightCollector = preflightCollector ??
            throw new ArgumentNullException(nameof(preflightCollector));
        _workflowDriver = workflowDriver ?? throw new ArgumentNullException(nameof(workflowDriver));
        _processSafety = processSafety ?? throw new ArgumentNullException(nameof(processSafety));
        _approvalAuthority = approvalAuthority ?? UnavailableApprovalAuthority.Instance;
        _preapprovalCollector = preapprovalCollector ??
            UnavailablePreapprovalEvidenceCollector.Instance;
    }

    public async ValueTask<OperatorPublicResult> PreapprovalReadinessAsync(
        PreapprovalReadinessRequest request,
        CancellationToken cancellationToken)
    {
        PreapprovalEvidenceCollectionResult collection =
            await _preapprovalCollector.CollectAsync(
                request.ExpectedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        if (!collection.Succeeded || collection.Evidence is null)
        {
            return Failure(
                "preapproval-readiness",
                gatePassed: false,
                state: "evidence_unavailable",
                collection.Reason);
        }

        return new OperatorPublicResult(
            OperatorContract.PublicCode,
            "preapproval-readiness",
            Ok: true,
            GatePassed: true,
            ForwardAllowed: false,
            RestorationRequired: false,
            State: "preapproval_ready",
            Reason: ReasonName(OperatorReason.Ok),
            SystemMutated: false,
            collection.Evidence);
    }

    public FailureSafetyState ReadFailureSafetyState()
    {
        EphemeralProcessSafetyState process = ReadEphemeralSafety();

        bool receiptReadSucceeded;
        bool activeRun;
        bool receiptMutationMayHaveOccurred;
        try
        {
            RecoverySnapshot snapshot = _receiptAuthority.Verify();
            receiptReadSucceeded = true;
            activeRun = !snapshot.Sealed;
            receiptMutationMayHaveOccurred = SnapshotMutationMayHaveOccurred(snapshot);
        }
        catch (ReceiptException exception) when (
            exception.Reason == Wvac.ProtectedReceipts.Reason.RunNotFound)
        {
            receiptReadSucceeded = true;
            activeRun = false;
            receiptMutationMayHaveOccurred = false;
        }
        catch
        {
            receiptReadSucceeded = false;
            activeRun = true;
            receiptMutationMayHaveOccurred = true;
        }

        return new FailureSafetyState(
            ReadSucceeded: receiptReadSucceeded && process.ReadSucceeded,
            ActiveRun: activeRun,
            MutationMayHaveOccurred:
                receiptMutationMayHaveOccurred || process.MutationMayHaveOccurred,
            ProcessMayBeAlive: process.ProcessMayBeAlive);
    }

    public async ValueTask<OperatorPublicResult> PreflightAsync(
        PreflightRequest request,
        CancellationToken cancellationToken)
    {
        try
        {
            RecoverySnapshot existing = _receiptAuthority.Verify();
            return FromSnapshot(
                "preflight",
                ok: false,
                gatePassed: false,
                PinMatches(existing.ApprovedPinSetSha256, request.ExpectedPinSetSha256)
                    ? OperatorReason.StateUnavailable
                    : OperatorReason.BindingMismatch,
                existing);
        }
        catch (ReceiptException exception) when (
            exception.Reason is Wvac.ProtectedReceipts.Reason.RunNotFound or
                Wvac.ProtectedReceipts.Reason.JournalInvalid)
        {
            // An absent root or an unauthenticated incomplete initialization is
            // resolved below from the single fresh collection. An authenticated
            // active run returned above and is never offered to cleanup.
        }
        catch (ReceiptException exception)
        {
            return Failure(
                "preflight",
                gatePassed: false,
                state: "state_unavailable",
                MapReceiptFailure(exception, OperatorReason.StateUnavailable));
        }

        RawPreflightCollectionResult collection = await _preflightCollector.CollectAsync(
            request.ExpectedPinSetSha256,
            cancellationToken).ConfigureAwait(false);
        using (collection)
        {
            if (!collection.Succeeded)
            {
                return Failure(
                    "preflight",
                    gatePassed: false,
                    state: "evidence_unavailable",
                    collection.Reason);
            }

            ManifestV2.ValidatedPreflightV2 validated;
            try
            {
                validated = _receiptAuthority.ValidatePreflightV2(
                    collection.CloneValidationRequest());
            }
            catch (ReceiptException)
            {
                return Failure(
                    "preflight",
                    gatePassed: false,
                    state: "evidence_rejected",
                    OperatorReason.EvidenceGateFailed);
            }

            if (!PinMatches(validated.ApprovedPinSetSha256, request.ExpectedPinSetSha256))
            {
                return Failure(
                    "preflight",
                    gatePassed: false,
                    state: "pin_gate_failed",
                    OperatorReason.PinGateFailed);
            }

            ApprovalGrantV2? approval;
            try
            {
                approval = _approvalAuthority.TryIssue(validated);
            }
            catch
            {
                approval = null;
            }
            if (approval is null || !approval.TryActivate(validated))
            {
                return Failure(
                    "preflight",
                    gatePassed: false,
                    state: "approval_required",
                    OperatorReason.ApprovalRequired);
            }

            RecoverySnapshot initialized;
            try
            {
                try
                {
                    initialized = _receiptAuthority.RecoverInitializationV2(validated, approval);
                }
                catch (Exception recoveryException) when (
                    recoveryException is DirectoryNotFoundException ||
                    recoveryException is ReceiptException
                    {
                        Reason: Wvac.ProtectedReceipts.Reason.RunNotFound,
                    })
                {
                    try
                    {
                        _receiptAuthority.CleanupIncompleteInitialization();
                        return Failure(
                            "preflight",
                            gatePassed: false,
                            state: "state_unavailable",
                            OperatorReason.StateUnavailable);
                    }
                    catch (ReceiptException cleanupException) when (
                        cleanupException.Reason ==
                            Wvac.ProtectedReceipts.Reason.RunNotFound)
                    {
                        initialized = _receiptAuthority.InitializeV2(
                            validated,
                            collection.PrivacyDigestKey,
                            approval);
                    }
                    catch (ReceiptException cleanupException)
                    {
                        return Failure(
                            "preflight",
                            gatePassed: false,
                            state: "state_unavailable",
                            MapReceiptFailure(
                                cleanupException,
                                OperatorReason.StateUnavailable));
                    }
                }
                catch (ReceiptException)
                {
                    try
                    {
                        _receiptAuthority.CleanupIncompleteInitialization();
                    }
                    catch (ReceiptException cleanupException)
                    {
                        return Failure(
                            "preflight",
                            gatePassed: false,
                            state: "state_unavailable",
                            MapReceiptFailure(
                                cleanupException,
                                OperatorReason.StateUnavailable));
                    }

                    return Failure(
                        "preflight",
                        gatePassed: false,
                        state: "state_unavailable",
                        OperatorReason.StateUnavailable);
                }
                catch
                {
                    try
                    {
                        _receiptAuthority.CleanupIncompleteInitialization();
                    }
                    catch
                    {
                        return Failure(
                            "preflight",
                            gatePassed: false,
                            state: "state_unavailable",
                            OperatorReason.InternalFailure);
                    }

                    return Failure(
                        "preflight",
                        gatePassed: false,
                        state: "state_unavailable",
                        OperatorReason.InternalFailure);
                }
            }
            catch (ReceiptException exception)
            {
                return Failure(
                    "preflight",
                    gatePassed: false,
                    state: "state_unavailable",
                    MapReceiptFailure(exception, OperatorReason.StateUnavailable));
            }

            if (!PinMatches(initialized.ApprovedPinSetSha256, request.ExpectedPinSetSha256))
            {
                return FromSnapshot(
                    "preflight",
                    ok: false,
                    gatePassed: false,
                    OperatorReason.BindingMismatch,
                    initialized);
            }

            return FromSnapshot(
                "preflight",
                ok: true,
                gatePassed: true,
                OperatorReason.Ok,
                initialized);
        }
    }

    public async ValueTask<OperatorPublicResult> AdvanceAsync(
        AdvanceRequest request,
        CancellationToken cancellationToken)
    {
        RecoverySnapshot before;
        try
        {
            before = _receiptAuthority.Verify();
        }
        catch (ReceiptException exception) when (
            exception.Reason == Wvac.ProtectedReceipts.Reason.RunNotFound)
        {
            return ResumeOrReadCompletedCleanup(
                "advance",
                request.ExpectedPinSetSha256,
                allowCleanupResume: true);
        }
        catch (ReceiptException exception)
        {
            OperatorReason reason = MapReceiptFailure(
                exception,
                OperatorReason.StateUnavailable);
            return Failure(
                "advance",
                gatePassed: false,
                state: reason == OperatorReason.PreflightRequired
                    ? "preflight_required"
                    : "state_unavailable",
                reason);
        }

        if (!PinMatches(before.ApprovedPinSetSha256, request.ExpectedPinSetSha256))
        {
            return FromSnapshot(
                "advance",
                ok: false,
                gatePassed: false,
                OperatorReason.BindingMismatch,
                before);
        }

        if (before.Sealed && before.SealPassed)
        {
            return CompleteSealedPassCleanup(
                "advance",
                request.ExpectedPinSetSha256,
                before);
        }

        WorkflowStepResult step = await _workflowDriver.AdvanceAsync(
            _receiptAuthority,
            before,
            cancellationToken).ConfigureAwait(false);
        if (step.Succeeded != (step.Reason == OperatorReason.Ok))
        {
            step = new WorkflowStepResult(
                Succeeded: false,
                OperatorReason.InternalFailure,
                ProductionProofAdvanceStop.ExecutionUnavailable);
        }

        RecoverySnapshot after;
        try
        {
            // The workflow result carries no state. Only a new authenticated replay
            // can authorize the public result or a subsequent step.
            after = _receiptAuthority.Verify();
        }
        catch (ReceiptException exception)
        {
            return Failure(
                "advance",
                gatePassed: true,
                state: "state_unavailable",
                MapReceiptFailure(exception, OperatorReason.StateUnavailable));
        }

        if (!PinMatches(after.ApprovedPinSetSha256, request.ExpectedPinSetSha256))
        {
            return FromSnapshot(
                "advance",
                ok: false,
                gatePassed: false,
                OperatorReason.BindingMismatch,
                after);
        }

        if (after.Sealed && after.SealPassed)
        {
            return CompleteSealedPassCleanup(
                "advance",
                request.ExpectedPinSetSha256,
                after);
        }

        return FromSnapshot(
            "advance",
            step.Succeeded,
            gatePassed: true,
            step.Reason,
            after,
            suppressForward: RequiresExternalStop(step.Stop));
    }

    public ValueTask<OperatorPublicResult> StatusAsync(
        StatusRequest request,
        CancellationToken cancellationToken)
    {
        RecoverySnapshot snapshot;
        try
        {
            snapshot = _receiptAuthority.Verify();
        }
        catch (ReceiptException exception) when (
            exception.Reason == Wvac.ProtectedReceipts.Reason.RunNotFound)
        {
            return ValueTask.FromResult(ResumeOrReadCompletedCleanup(
                "status",
                request.ExpectedPinSetSha256,
                allowCleanupResume: false));
        }
        catch (ReceiptException exception)
        {
            OperatorReason reason = MapReceiptFailure(
                exception,
                OperatorReason.StateUnavailable);
            return ValueTask.FromResult(Failure(
                "status",
                gatePassed: false,
                state: reason == OperatorReason.PreflightRequired
                    ? "not_found"
                    : "state_unavailable",
                reason));
        }

        if (!PinMatches(snapshot.ApprovedPinSetSha256, request.ExpectedPinSetSha256))
        {
            return ValueTask.FromResult(FromSnapshot(
                "status",
                ok: false,
                gatePassed: false,
                OperatorReason.BindingMismatch,
                snapshot));
        }

        cancellationToken.ThrowIfCancellationRequested();

        if (snapshot.Sealed && snapshot.SealPassed)
        {
            return ValueTask.FromResult(new OperatorPublicResult(
                OperatorContract.PublicCode,
                "status",
                Ok: false,
                GatePassed: true,
                ForwardAllowed: false,
                RestorationRequired: false,
                State: "cleanup_required",
                Reason: "state_unavailable",
                SystemMutated: false));
        }

        return ValueTask.FromResult(FromSnapshot(
            "status",
            ok: true,
            gatePassed: true,
            OperatorReason.Ok,
            snapshot,
            suppressForward: SnapshotAwaitsExternalAction(snapshot)));
    }

    private OperatorPublicResult CompleteSealedPassCleanup(
        string operation,
        string expectedPinSetSha256,
        RecoverySnapshot snapshot)
    {
        if (!snapshot.Sealed || !snapshot.SealPassed || snapshot.RestorationRequired ||
            snapshot.ActiveMutationIds.Count != 0)
        {
            return FinalEvidenceUnavailable(operation, gatePassed: true);
        }

        try
        {
            PrivacySafeFinalEvidence before =
                _receiptAuthority.ReadPrivacySafeFinalEvidence();
            if (!FinalEvidenceMatches(before, expectedPinSetSha256))
            {
                return FinalEvidenceBindingFailure(operation, before, expectedPinSetSha256);
            }

            PrivacySafeFinalEvidence cleaned = _receiptAuthority.CleanupSealedRun();
            if (before != cleaned ||
                !FinalEvidenceMatches(cleaned, expectedPinSetSha256))
            {
                return FinalEvidenceUnavailable(operation, gatePassed: true);
            }
            return CompletedCleanup(operation, cleaned);
        }
        catch
        {
            return FinalEvidenceUnavailable(operation, gatePassed: true);
        }
    }

    private OperatorPublicResult ResumeOrReadCompletedCleanup(
        string operation,
        string expectedPinSetSha256,
        bool allowCleanupResume)
    {
        try
        {
            PrivacySafeFinalEvidence activeEvidence =
                _receiptAuthority.ReadPrivacySafeFinalEvidence();
            return FinalEvidenceMatches(activeEvidence, expectedPinSetSha256)
                ? FinalEvidenceUnavailable(operation, gatePassed: true)
                : FinalEvidenceBindingFailure(
                    operation, activeEvidence, expectedPinSetSha256);
        }
        catch (ReceiptException exception) when (
            exception.Reason == Wvac.ProtectedReceipts.Reason.RunNotFound)
        {
            return Failure(
                operation,
                gatePassed: false,
                state: operation == "status" ? "not_found" : "preflight_required",
                OperatorReason.PreflightRequired);
        }
        catch
        {
            if (!allowCleanupResume)
            {
                return FinalEvidenceUnavailable(operation, gatePassed: false);
            }
        }

        try
        {
            PrivacySafeFinalEvidence cleaned = _receiptAuthority.CleanupSealedRun();
            if (!FinalEvidenceMatches(cleaned, expectedPinSetSha256))
            {
                return FinalEvidenceBindingFailure(
                    operation, cleaned, expectedPinSetSha256);
            }
            return CompletedCleanup(operation, cleaned);
        }
        catch
        {
            return FinalEvidenceUnavailable(operation, gatePassed: false);
        }
    }

    private static bool FinalEvidenceMatches(
        PrivacySafeFinalEvidence evidence,
        string expectedPinSetSha256) =>
        evidence.ProofComplete && evidence.RestorationVerified &&
        evidence.ReceiptIndexVerified && evidence.Sealed && evidence.SealPassed &&
        evidence.TrialCount == TrialMatrix.All.Count &&
        PinMatches(evidence.ApprovedPinSetSha256, expectedPinSetSha256);

    private OperatorPublicResult CompletedCleanup(
        string operation,
        PrivacySafeFinalEvidence evidence)
    {
        _ = evidence;
        EphemeralProcessSafetyState process = ReadEphemeralSafety();
        if (!process.ReadSucceeded || process.ProcessMayBeAlive ||
            process.MutationMayHaveOccurred)
        {
            return FinalEvidenceUnavailable(operation, gatePassed: true);
        }
        return new OperatorPublicResult(
            OperatorContract.PublicCode,
            operation,
            Ok: true,
            GatePassed: true,
            ForwardAllowed: false,
            RestorationRequired: false,
            State: "cleanup_complete",
            Reason: "ok",
            SystemMutated: false);
    }

    private static OperatorPublicResult FinalEvidenceBindingFailure(
        string operation,
        PrivacySafeFinalEvidence evidence,
        string expectedPinSetSha256) => new(
            OperatorContract.PublicCode,
            operation,
            Ok: false,
            GatePassed: false,
            ForwardAllowed: false,
            RestorationRequired: !evidence.RestorationVerified,
            State: "cleanup_complete",
            Reason: PinMatches(evidence.ApprovedPinSetSha256, expectedPinSetSha256)
                ? "evidence_gate_failed"
                : "binding_mismatch",
            SystemMutated: !evidence.RestorationVerified);

    private static OperatorPublicResult FinalEvidenceUnavailable(
        string operation,
        bool gatePassed) => new(
            OperatorContract.PublicCode,
            operation,
            Ok: false,
            gatePassed,
            ForwardAllowed: false,
            RestorationRequired: true,
            State: "state_unavailable",
            Reason: "state_unavailable",
            SystemMutated: true);

    private OperatorPublicResult Failure(
        string operation,
        bool gatePassed,
        string state,
        OperatorReason reason)
    {
        FailureSafetyState safety = ReadFailureSafetyState();
        return new OperatorPublicResult(
            OperatorContract.PublicCode,
            operation,
            Ok: false,
            gatePassed,
            ForwardAllowed: false,
            safety.RestorationRequiredConservatively,
            state,
            ReasonName(reason),
            SystemMutated: safety.MutationMayHaveOccurred);
    }

    private OperatorPublicResult FromSnapshot(
        string operation,
        bool ok,
        bool gatePassed,
        OperatorReason reason,
        RecoverySnapshot snapshot,
        bool suppressForward = false)
    {
        bool restorationRequired = snapshot.RestorationRequired;
        bool systemMutated = SnapshotMutationMayHaveOccurred(snapshot);
        EphemeralProcessSafetyState process = ReadEphemeralSafety();
        bool processSafe = process.ReadSucceeded &&
            !process.ProcessMayBeAlive && !process.MutationMayHaveOccurred;
        if (!processSafe)
        {
            ok = false;
            suppressForward = true;
            reason = OperatorReason.StateUnavailable;
            restorationRequired = true;
            systemMutated |= process.MutationMayHaveOccurred;
        }
        if (!ok)
        {
            FailureSafetyState safety = ReadFailureSafetyState();
            restorationRequired |= safety.RestorationRequiredConservatively;
            systemMutated |= safety.MutationMayHaveOccurred;
        }

        return new OperatorPublicResult(
            OperatorContract.PublicCode,
            operation,
            ok,
            gatePassed,
            ForwardAllowed: ok && snapshot.ForwardAllowed && !suppressForward,
            restorationRequired,
            SnapshotState(snapshot),
            ReasonName(reason),
            systemMutated);
    }

    private EphemeralProcessSafetyState ReadEphemeralSafety()
    {
        try
        {
            return _processSafety.Read() ?? EphemeralProcessSafetyState.Unknown;
        }
        catch
        {
            return EphemeralProcessSafetyState.Unknown;
        }
    }

    private static OperatorReason MapReceiptFailure(
        ReceiptException exception,
        OperatorReason fallback) => exception.Reason switch
        {
            Wvac.ProtectedReceipts.Reason.RunNotFound => OperatorReason.PreflightRequired,
            Wvac.ProtectedReceipts.Reason.InvalidRequest => OperatorReason.EvidenceGateFailed,
            _ => fallback,
        };

    private static bool PinMatches(string actual, string expected) =>
        string.Equals(actual, expected, StringComparison.Ordinal);

    internal static bool RequiresExternalStop(ProductionProofAdvanceStop stop) => stop is
        ProductionProofAdvanceStop.RebootRequired or
        ProductionProofAdvanceStop.PhysicalActionRequired;

    internal static bool SnapshotAwaitsExternalAction(RecoverySnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        if (snapshot.RequiredSecurityReadbacks.Contains(
                "testsigning-restored",
                StringComparer.Ordinal) ||
            snapshot.RequiredSecurityReadbacks.Contains(
                "secure-boot-on",
                StringComparer.Ordinal))
        {
            return true;
        }

        RecoveryMutationSnapshot? pending = snapshot.Mutations.FirstOrDefault(mutation =>
            mutation.Active &&
            !mutation.SelectorPresent &&
            ((string.Equals(
                  snapshot.Phase,
                  nameof(ProductionProofWorkflowPhase.SecureBootCompleted),
                  StringComparison.Ordinal) &&
              string.Equals(
                  mutation.ForwardId,
                  "disable-secure-boot",
                  StringComparison.Ordinal)) ||
             (string.Equals(
                  snapshot.Phase,
                  nameof(ProductionProofWorkflowPhase.TestSigningCompleted),
                  StringComparison.Ordinal) &&
              string.Equals(
                  mutation.ForwardId,
                  "enable-testsigning",
                  StringComparison.Ordinal))));
        return pending is not null;
    }

    private static bool SnapshotMutationMayHaveOccurred(RecoverySnapshot snapshot) =>
        snapshot.RestorationRequired || snapshot.ActiveMutationIds.Count > 0;

    internal static string SnapshotState(RecoverySnapshot snapshot)
    {
        if (snapshot.Sealed)
        {
            return snapshot.SealPassed ? "sealed_pass" : "sealed_abort";
        }
        if (snapshot.FinalRestorationRecorded)
        {
            return "restored";
        }
        if (snapshot.RequiredSecurityReadback is not null ||
            snapshot.RequiredSecurityReadbacks.Count > 0)
        {
            return "security_readback_required";
        }
        if (snapshot.PendingRollbackInverse is not null ||
            snapshot.PendingRollbackOrder.Count > 0)
        {
            return "rollback_required";
        }
        if (snapshot.Aborted || snapshot.FailureRecorded)
        {
            return "aborted";
        }

        return PhaseState(snapshot.Phase);
    }

    private static string PhaseState(string phase)
    {
        if (string.IsNullOrEmpty(phase) || phase.Length > 64 ||
            phase.Any(static character => !char.IsAsciiLetter(character)))
        {
            return "state_unavailable";
        }

        StringBuilder result = new(phase.Length + 8);
        for (var index = 0; index < phase.Length; index++)
        {
            char character = phase[index];
            if (index > 0 && char.IsAsciiLetterUpper(character) &&
                char.IsAsciiLetterLower(phase[index - 1]))
            {
                result.Append('_');
            }
            result.Append(char.ToLowerInvariant(character));
        }
        return result.ToString();
    }

    internal static string ReasonName(OperatorReason reason) => reason switch
    {
        OperatorReason.Ok => "ok",
        OperatorReason.SelftestPass => "selftest_pass",
        OperatorReason.SelftestFailed => "selftest_failed",
        OperatorReason.InvalidRequest => "invalid_request",
        OperatorReason.UnsupportedCommand => "unsupported_command",
        OperatorReason.UnsupportedPlatform => "unsupported_platform",
        OperatorReason.PreflightRequired => "preflight_required",
        OperatorReason.ApprovalRequired => "approval_required",
        OperatorReason.PinGateFailed => "pin_gate_failed",
        OperatorReason.ReadinessGateFailed => "readiness_gate_failed",
        OperatorReason.EvidenceGateFailed => "evidence_gate_failed",
        OperatorReason.StateUnavailable => "state_unavailable",
        OperatorReason.BindingMismatch => "binding_mismatch",
        OperatorReason.MutationNotImplemented => "mutation_not_implemented",
        OperatorReason.ProcessRejected => "process_rejected",
        OperatorReason.ProcessStartFailed => "process_start_failed",
        OperatorReason.ProcessTimedOut => "process_timed_out",
        OperatorReason.ProcessOutputLimit => "process_output_limit",
        _ => "internal_failure",
    };
}
