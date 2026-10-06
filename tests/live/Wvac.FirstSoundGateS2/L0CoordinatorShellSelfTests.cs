using System.Text.Json;

namespace Wvac.FirstSoundGateS2;

internal static class L0CoordinatorShellSelfTests
{
    internal static bool Run(RecoveryCardStore store)
    {
        if (!RunFullLifecycle(store)) throw new GateS2Exception("l0_coordinator_full_lifecycle");
        if (!RunStartedFailureReconciliation(store))
        {
            throw new GateS2Exception("l0_coordinator_started_reconciliation");
        }
        if (!RunOutcomeUnknownRecovery(store))
        {
            throw new GateS2Exception("l0_coordinator_outcome_unknown");
        }
        if (!RunBlockedDoesNotTouchCardOrPort(store))
        {
            throw new GateS2Exception("l0_coordinator_blocked_side_effect");
        }
        return true;
    }

    private static bool RunFullLifecycle(RecoveryCardStore store)
    {
        string runId = Guid.NewGuid().ToString("D");
        store.Create(RecoveryCard.Create(SelfTests.Request(runId)));
        FakeL0CoordinatorPort port = new(store, runId);

        for (int index = 0; index < RecoveryCard.Operations.Count; index++)
        {
            RecoveryOperationDefinition definition = RecoveryCard.Operations[index];
            L0ActionKind expected = index < RecoveryCard.ForwardOperationCount
                ? L0ActionKind.BeginForward
                : L0ActionKind.BeginRecovery;
            L0CoordinatorResult result = AdvanceFresh(store, port, runId);
            if (!ResultMatches(result, expected, definition.Name, cardUpdated: true, runId))
            {
                return false;
            }

            RecoveryCard card = store.Load(runId);
            string expectedState = definition.Name == "final_restoration"
                ? RecoveryCard.Started
                : RecoveryCard.Completed;
            if (card.Payload.Steps[index].State != expectedState)
            {
                return false;
            }
        }

        for (int sampleCount = 1; sampleCount <= 2; sampleCount++)
        {
            L0CoordinatorResult result = AdvanceFresh(store, port, runId);
            if (!ResultMatches(result, L0ActionKind.CollectRestorationSample,
                    "final_restoration", cardUpdated: true, runId))
            {
                return false;
            }
            RecoveryCard card = store.Load(runId);
            if (card.Payload.RestorationSamples.Count != sampleCount)
            {
                return false;
            }
        }

        int portCallsBeforeCleanup = port.TotalCalls;
        L0CoordinatorResult cleanup = AdvanceFresh(store, port, runId);
        if (!ResultMatches(cleanup, L0ActionKind.Cleanup, null, cardUpdated: true, runId) ||
            port.TotalCalls != portCallsBeforeCleanup ||
            port.ExecutionCalls.Count != RecoveryCard.Operations.Count ||
            port.ReconciliationCalls.Count != 0 || port.SampleCalls.Count != 2 ||
            !port.AllExecutionsObservedDurableStartedState)
        {
            return false;
        }

        try
        {
            _ = store.Load(runId);
            return false;
        }
        catch (GateS2Exception exception) when (exception.Reason == "card_not_found")
        {
            return true;
        }
    }

    private static bool RunStartedFailureReconciliation(RecoveryCardStore store)
    {
        string runId = Guid.NewGuid().ToString("D");
        RecoveryCard card = RecoveryCard.Create(SelfTests.Request(runId));
        store.Create(card);
        FakeL0CoordinatorPort port = new(store, runId);
        port.ThrowOnExecute.Add("security_prepare");

        try
        {
            _ = AdvanceFresh(store, port, runId);
            return false;
        }
        catch (GateS2Exception exception) when (exception.Reason == "synthetic_execute_failure")
        {
        }

        card = store.Load(runId);
        if (card.Payload.Steps[0].State != RecoveryCard.Started ||
            !port.AllExecutionsObservedDurableStartedState || port.ExecutionCalls.Count != 1)
        {
            return false;
        }

        L0CoordinatorResult reconciled = AdvanceFresh(store, port, runId);
        if (!ResultMatches(reconciled, L0ActionKind.ReconcileStarted, "security_prepare",
                cardUpdated: true, runId) || port.ReconciliationCalls.Count != 1)
        {
            return false;
        }

        card = store.Load(runId);
        if (!card.Payload.ForwardClosed || card.Payload.Steps[0].State != RecoveryCard.Completed)
        {
            return false;
        }

        L0CoordinatorResult recovery = AdvanceFresh(store, port, runId);
        return ResultMatches(recovery, L0ActionKind.BeginRecovery, "wvac_audio_restore",
            cardUpdated: true, runId) &&
               port.ExecutionCalls.SequenceEqual(["security_prepare", "wvac_audio_restore"]);
    }

    private static bool RunOutcomeUnknownRecovery(RecoveryCardStore store)
    {
        string runId = Guid.NewGuid().ToString("D");
        RecoveryCard card = RecoveryCard.Create(SelfTests.Request(runId));
        store.Create(card);
        card = store.Load(runId);
        card.Begin("security_prepare");
        store.Save(card);

        FakeL0CoordinatorPort port = new(store, runId);
        port.ReconciliationOverrides["security_prepare"] = new L0PortReconciliation(
            RecoveryCard.OutcomeUnknown, true, SelfTests.PrivateEvidence("security_prepare", runId));

        L0CoordinatorResult reconciled = AdvanceFresh(store, port, runId);
        if (!ResultMatches(reconciled, L0ActionKind.ReconcileStarted, "security_prepare",
                cardUpdated: true, runId) || port.ExecutionCalls.Count != 0)
        {
            return false;
        }

        card = store.Load(runId);
        if (card.Payload.Steps[0].State != RecoveryCard.OutcomeUnknown ||
            !card.Payload.ForwardClosed)
        {
            return false;
        }

        L0CoordinatorResult recovery = AdvanceFresh(store, port, runId);
        return ResultMatches(recovery, L0ActionKind.BeginRecovery, "wvac_audio_restore",
                   cardUpdated: true, runId) &&
               port.ExecutionCalls.SequenceEqual(["wvac_audio_restore"]) &&
               card.Payload.Steps.Take(RecoveryCard.ForwardOperationCount)
                   .Skip(1).All(step => step.State == RecoveryCard.NotStarted);
    }

    private static bool RunBlockedDoesNotTouchCardOrPort(RecoveryCardStore store)
    {
        string runId = Guid.NewGuid().ToString("D");
        RecoveryCard card = RecoveryCard.Create(SelfTests.Request(runId));
        store.Create(card);
        card = store.Load(runId);
        for (int index = 0; index < RecoveryCard.ForwardOperationCount - 1; index++)
        {
            string operation = RecoveryCard.Operations[index].Name;
            card.Begin(operation);
            card.Complete(operation, SelfTests.CreatesObligation(operation),
                SelfTests.PrivateEvidence(operation, runId));
            store.Save(card);
        }
        string firstSound = RecoveryCard.Operations[RecoveryCard.ForwardOperationCount - 1].Name;
        card.Begin(firstSound);
        card.Reconcile(firstSound, RecoveryCard.OutcomeUnknown, true,
            SelfTests.PrivateEvidence(firstSound, runId));
        store.Save(card);

        for (int index = RecoveryCard.ForwardOperationCount;
             index < RecoveryCard.Operations.Count - 1; index++)
        {
            string operation = RecoveryCard.Operations[index].Name;
            card.Begin(operation);
            card.Complete(operation, false, SelfTests.PrivateEvidence(operation, runId));
            store.Save(card);
        }

        string before = JsonSerializer.Serialize(store.Load(runId).Payload);
        FakeL0CoordinatorPort port = new(store, runId);
        L0CoordinatorResult blocked = AdvanceFresh(store, port, runId);
        string after = JsonSerializer.Serialize(store.Load(runId).Payload);
        return ResultMatches(blocked, L0ActionKind.Blocked, null, cardUpdated: false, runId) &&
               port.TotalCalls == 0 && before == after;
    }

    private static L0CoordinatorResult AdvanceFresh(RecoveryCardStore store,
        IL0CoordinatorPort port, string runId) => new L0Coordinator(store, port).Advance(runId);

    private static bool ResultMatches(L0CoordinatorResult result, L0ActionKind action,
        string? operation, bool cardUpdated, string runId)
    {
        string json = JsonSerializer.Serialize(result.PublicDetails);
        using JsonDocument document = JsonDocument.Parse(json);
        HashSet<string> properties = document.RootElement.EnumerateObject()
            .Select(property => property.Name).ToHashSet(StringComparer.Ordinal);
        return result.Action == action && result.Operation == operation &&
               result.CardUpdated == cardUpdated &&
               properties.SetEquals(["action", "operation", "reason", "cardUpdated",
                   "systemMutated", "realOperationsPerformed", "firstSoundVerdict"]) &&
               !json.Contains(runId, StringComparison.OrdinalIgnoreCase) &&
               !json.Contains(SelfTests.SyntheticTargetEndpointIds[0], StringComparison.Ordinal) &&
               !json.Contains(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase) &&
               !json.Contains("selector", StringComparison.OrdinalIgnoreCase) &&
               !json.Contains("endpoint", StringComparison.OrdinalIgnoreCase) &&
               !json.Contains("path", StringComparison.OrdinalIgnoreCase);
    }

    private sealed class FakeL0CoordinatorPort(RecoveryCardStore store, string runId)
        : IL0CoordinatorPort
    {
        private readonly RecoveryCardStore _store = store;
        private readonly string _runId = runId;

        internal List<string> ExecutionCalls { get; } = [];
        internal List<string> ReconciliationCalls { get; } = [];
        internal List<string> SampleCalls { get; } = [];
        internal HashSet<string> ThrowOnExecute { get; } = new(StringComparer.Ordinal);
        internal Dictionary<string, L0PortReconciliation> ReconciliationOverrides { get; } =
            new(StringComparer.Ordinal);
        internal bool AllExecutionsObservedDurableStartedState { get; private set; } = true;
        internal int TotalCalls => ExecutionCalls.Count + ReconciliationCalls.Count + SampleCalls.Count;

        public L0PortExecution Execute(string operation, IL0ExecutionContext context)
        {
            ExecutionCalls.Add(operation);
            RecoveryCard card = _store.Load(_runId);
            RecoveryStep? step = card.Payload.Steps.SingleOrDefault(candidate =>
                candidate.Name == operation);
            AllExecutionsObservedDurableStartedState &= step?.State == RecoveryCard.Started;
            if (ThrowOnExecute.Contains(operation))
            {
                throw new GateS2Exception("synthetic_execute_failure");
            }
            return new L0PortExecution(SelfTests.CreatesObligation(operation),
                SelfTests.PrivateEvidence(operation, _runId));
        }

        public L0PortReconciliation Reconcile(string operation)
        {
            ReconciliationCalls.Add(operation);
            return ReconciliationOverrides.TryGetValue(operation, out L0PortReconciliation? receipt)
                ? receipt
                : new L0PortReconciliation(RecoveryCard.Completed,
                    SelfTests.CreatesObligation(operation),
                    SelfTests.PrivateEvidence(operation, _runId));
        }

        public string CollectRestorationSample(string operation)
        {
            SampleCalls.Add(operation);
            return SelfTests.StableRestoration;
        }
    }
}
