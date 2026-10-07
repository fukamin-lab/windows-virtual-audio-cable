namespace Wvac.FirstSoundGateS2;

// The M2 shell owns only existing card transitions. Production ports and composition remain absent.
internal interface IL0CoordinatorPort
{
    L0PortExecution Execute(string operation, IL0ExecutionContext context);
    L0PortReconciliation Reconcile(string operation);
    string CollectRestorationSample(string operation);
}

internal sealed record L0PortExecution(bool ObligationCreated, string EvidenceBase64,
    bool FirstSoundFailed = false, bool SystemMutated = false, bool RealOperationsPerformed = false);

internal sealed record L0ExecutionBinding(string RunId, string SourceCommit, string SourceTree,
    string ArtifactManifestSha256, string ApprovalDigest, long Revision)
{
    internal static L0ExecutionBinding From(RecoveryCard card) => new(card.Payload.RunId,
        card.Payload.SourceCommit, card.Payload.SourceTree, card.Payload.ArtifactManifestSha256,
        card.Payload.ApprovalDigest, card.Payload.Revision);
    public override string ToString() => nameof(L0ExecutionBinding);
}

// Only the coordinator's private implementation supplies a live execution context.
// It expires when the synchronous port call returns; it is not Owner authorization.
internal interface IL0ExecutionContext
{
    L0ExecutionBinding Binding { get; }
    RecoveryCard ReadStartedCard(string operation);
    void RecordFirstSoundStop(string evidenceBase64);
}

// Fixed target journal operations only; no caller-selected native command or action callback.
internal interface IWitnessedTargetExecutionContext : IL0ExecutionContext
{
    void RecordTargets(WitnessedTargetObservation observation);
    string BeginTarget(string role, string component, string direction);
    void CompleteTarget(string attemptId, WitnessedTargetObservation observation);
}

internal sealed record L0PortReconciliation(string Resolution, bool ObligationCreated,
    string EvidenceBase64);

internal sealed record L0CoordinatorResult(L0ActionKind Action, string? Operation, string Reason,
    bool CardUpdated, bool SystemMutated = false, bool RealOperationsPerformed = false,
    string? FirstSoundVerdict = null)
{
    internal object PublicDetails => new
    {
        action = Action.ToString(),
        operation = Operation,
        reason = Reason,
        cardUpdated = CardUpdated,
        systemMutated = SystemMutated,
        realOperationsPerformed = RealOperationsPerformed,
        firstSoundVerdict = FirstSoundVerdict,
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

        L0PortExecution receipt;
        using (CurrentExecutionContext context = new(_store, card, operation))
        {
            _ = context.ReadStartedCard(operation);
            receipt = _port.Execute(operation, context)
                ?? throw new GateS2Exception("port_invalid");
            card = context.ReadStartedCard(operation);
        }
        if (receipt.FirstSoundFailed)
        {
            if (operation != "first_sound_test" || receipt.ObligationCreated)
                throw new GateS2Exception("port_invalid");
            card.FailFirstSound(receipt.EvidenceBase64);
        }
        else
        {
            card.Complete(operation, receipt.ObligationCreated, receipt.EvidenceBase64);
        }
        _store.Save(card);
        string? verdict = operation == "first_sound_test" ? card.ReadFirstSoundVerdict() : null;
        return new L0CoordinatorResult(decision.Kind, operation,
            receipt.FirstSoundFailed ? "first_sound_verified_failure" : decision.Reason,
            true, receipt.SystemMutated, receipt.RealOperationsPerformed, verdict);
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
        if (card.IsWitnessed) card.AddWitnessedRestorationSample(digest);
        else card.AddRestorationSample(digest);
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

    private sealed class CurrentExecutionContext(RecoveryCardStore store, RecoveryCard card,
        string operation) : IWitnessedTargetExecutionContext, IDisposable
    {
        private bool _active = true;
        public L0ExecutionBinding Binding { get; private set; } = L0ExecutionBinding.From(card);

        public RecoveryCard ReadStartedCard(string requestedOperation)
        {
            if (!_active || operation != requestedOperation)
                throw new GateS2Exception("l0_execution_context_expired");
            RecoveryCard current = store.Load(Binding.RunId);
            if (L0ExecutionBinding.From(current) != Binding ||
                current.Payload.Steps.Single(step => step.Name == operation).State != RecoveryCard.Started)
                throw new GateS2Exception("l0_execution_context_stale");
            return current;
        }

        public void RecordFirstSoundStop(string evidenceBase64)
        {
            RecoveryCard current = ReadStartedCard("first_sound_test");
            current.RecordFirstSoundStop(evidenceBase64);
            store.Save(current);
            Binding = L0ExecutionBinding.From(current);
            _ = ReadStartedCard("first_sound_test");
        }

        public void RecordTargets(WitnessedTargetObservation observation)
        {
            RecoveryCard current = ReadStartedCard("wvac_audio_adjust");
            current.RecordWitnessedTargets(observation);
            SaveWitnessed(current);
        }
        public string BeginTarget(string role, string component, string direction)
        {
            string expected = direction == "adjust" ? "wvac_audio_adjust" :
                direction == "restore" ? "wvac_audio_restore" : throw new GateS2Exception("witnessed_attempt_invalid");
            RecoveryCard current = ReadStartedCard(expected);
            string id = current.BeginWitnessedTarget(role, component, direction);
            SaveWitnessed(current);
            return id;
        }
        public void CompleteTarget(string attemptId, WitnessedTargetObservation observation)
        {
            RecoveryCard current = ReadStartedCard(operation);
            current.CompleteWitnessedTarget(attemptId, observation);
            SaveWitnessed(current);
        }
        private void SaveWitnessed(RecoveryCard current)
        {
            if (!current.IsWitnessed) throw new GateS2Exception("witnessed_card_required");
            store.Save(current);
            Binding = L0ExecutionBinding.From(current);
            _ = ReadStartedCard(operation);
        }

        public void Dispose() => _active = false;
    }
}
