namespace Wvac.FirstSoundGateS2;

// The M2 shell owns only existing card transitions. Production ports and composition remain absent.
internal interface IL0CoordinatorPort
{
    L0PortExecution Execute(string operation);
    L0PortReconciliation Reconcile(string operation);
    string CollectRestorationSample(string operation);
}

internal sealed record L0PortExecution(bool ObligationCreated, string EvidenceBase64);

internal sealed record L0PortReconciliation(string Resolution, bool ObligationCreated,
    string EvidenceBase64);

internal sealed record L0CoordinatorResult(L0ActionKind Action, string? Operation, string Reason,
    bool CardUpdated)
{
    internal object PublicDetails => new
    {
        action = Action.ToString(),
        operation = Operation,
        reason = Reason,
        cardUpdated = CardUpdated,
        systemMutated = false,
        realOperationsPerformed = false,
    };
}

internal sealed class L0Coordinator
{
    private readonly RecoveryCardStore _store;
    private readonly IL0CoordinatorPort _port;

    internal L0Coordinator(RecoveryCardStore store, IL0CoordinatorPort port)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _port = port ?? throw new ArgumentNullException(nameof(port));
    }

    internal L0CoordinatorResult Advance(string runId)
    {
        using RecoveryCardLease lease = _store.AcquireLease(runId);
        RecoveryCard card = _store.Load(runId);
        L0ActionDecision decision = L0ActionPlanner.Decide(card);

        return decision.Kind switch
        {
            L0ActionKind.BeginForward or L0ActionKind.BeginRecovery => Execute(card, decision),
            L0ActionKind.ReconcileStarted => Reconcile(card, decision),
            L0ActionKind.CollectRestorationSample => CollectRestorationSample(card, decision),
            L0ActionKind.Cleanup => Cleanup(card, decision),
            L0ActionKind.Blocked => Result(decision, cardUpdated: false),
            _ => throw new GateS2Exception("planner_invalid_action"),
        };
    }

    private L0CoordinatorResult Execute(RecoveryCard card, L0ActionDecision decision)
    {
        string operation = RequireOperation(decision);
        card.Begin(operation);
        _store.Save(card);

        L0PortExecution receipt = _port.Execute(operation)
            ?? throw new GateS2Exception("port_invalid");
        card.Complete(operation, receipt.ObligationCreated, receipt.EvidenceBase64);
        _store.Save(card);
        return Result(decision, cardUpdated: true);
    }

    private L0CoordinatorResult Reconcile(RecoveryCard card, L0ActionDecision decision)
    {
        string operation = RequireOperation(decision);
        L0PortReconciliation receipt = _port.Reconcile(operation)
            ?? throw new GateS2Exception("port_invalid");
        card.Reconcile(operation, receipt.Resolution, receipt.ObligationCreated,
            receipt.EvidenceBase64);
        _store.Save(card);
        return Result(decision, cardUpdated: true);
    }

    private L0CoordinatorResult CollectRestorationSample(RecoveryCard card,
        L0ActionDecision decision)
    {
        string operation = RequireOperation(decision);
        string digest = _port.CollectRestorationSample(operation);
        if (string.IsNullOrWhiteSpace(digest)) throw new GateS2Exception("port_invalid");
        card.AddRestorationSample(digest);
        _store.Save(card);
        return Result(decision, cardUpdated: true);
    }

    private L0CoordinatorResult Cleanup(RecoveryCard card, L0ActionDecision decision)
    {
        _store.Cleanup(card);
        return Result(decision, cardUpdated: true);
    }

    private static string RequireOperation(L0ActionDecision decision) =>
        decision.Operation ?? throw new GateS2Exception("planner_invalid_action");

    private static L0CoordinatorResult Result(L0ActionDecision decision, bool cardUpdated) => new(
        decision.Kind, decision.Operation, decision.Reason, cardUpdated);
}
