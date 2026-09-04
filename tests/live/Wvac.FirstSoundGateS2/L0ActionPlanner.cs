namespace Wvac.FirstSoundGateS2;

internal enum L0ActionKind
{
    BeginForward,
    ReconcileStarted,
    BeginRecovery,
    CollectRestorationSample,
    Cleanup,
    Blocked,
}

internal sealed record L0ActionDecision(
    L0ActionKind Kind,
    string? Operation,
    string Reason)
{
    internal object PublicDetails => new
    {
        action = Kind.ToString(),
        operation = Operation,
        reason = Reason,
    };
}

// Pure projection only: the recovery card remains the sole durable state and authority boundary.
internal static class L0ActionPlanner
{
    internal static L0ActionDecision Decide(RecoveryCard card)
    {
        ArgumentNullException.ThrowIfNull(card);
        card.Validate();

        IReadOnlyList<RecoveryStep> steps = card.Payload.Steps;
        IReadOnlyList<string> unresolved = card.UnresolvedObligations();
        RecoveryStep finalRestoration = steps[^1];
        RecoveryStep? started = steps.SingleOrDefault(step => step.State == RecoveryCard.Started);
        if (started is not null)
        {
            if (ReferenceEquals(started, finalRestoration) && started.ProtectedEvidence is not null)
            {
                if (unresolved.Any(operation => operation != finalRestoration.Name))
                {
                    return new L0ActionDecision(L0ActionKind.Blocked, null,
                        "unresolved_obligations");
                }

                return new L0ActionDecision(L0ActionKind.CollectRestorationSample,
                    started.Name, "restoration_sample_required");
            }

            return new L0ActionDecision(L0ActionKind.ReconcileStarted, started.Name,
                "started_operation_requires_reconciliation");
        }

        if (card.CleanupAllowed)
        {
            return new L0ActionDecision(L0ActionKind.Cleanup, null, "cleanup_ready");
        }

        RecoveryStep? nextForward = steps.Take(RecoveryCard.ForwardOperationCount)
            .FirstOrDefault(step => step.State == RecoveryCard.NotStarted);
        if (!card.Payload.ForwardClosed && nextForward is not null)
        {
            return new L0ActionDecision(L0ActionKind.BeginForward, nextForward.Name,
                "next_forward_operation");
        }

        RecoveryStep? nextRecovery = steps.Skip(RecoveryCard.ForwardOperationCount)
            .FirstOrDefault(step => step.State == RecoveryCard.NotStarted);
        if (nextRecovery is not null)
        {
            if (ReferenceEquals(nextRecovery, finalRestoration) && unresolved.Count != 0)
            {
                return new L0ActionDecision(L0ActionKind.Blocked, null,
                    "unresolved_obligations");
            }

            return new L0ActionDecision(L0ActionKind.BeginRecovery, nextRecovery.Name,
                "next_recovery_operation");
        }

        return new L0ActionDecision(L0ActionKind.Blocked, null,
            unresolved.Count == 0 ? "card_state_not_actionable" : "unresolved_obligations");
    }
}
