using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Wvac.FirstSoundGateS2;

internal sealed record SelfTestResult(bool Passed, string Reason, object PublicDetails);

internal static class SelfTests
{
    internal const string SourceCommit = "1111111111111111111111111111111111111111";
    internal const string SourceTree = "2222222222222222222222222222222222222222";
    private const string ManifestSha =
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    private const string ApprovalSha =
        "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    internal const string StableRestoration =
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    internal const string SyntheticPublishedInf = "oem42.inf";
    internal static readonly string[] SyntheticTargetEndpointIds =
        ["target-a-render", "target-a-capture", "target-b-render", "target-b-capture"];

    internal static SelfTestResult Run()
    {
        string root = Path.Combine(Path.GetTempPath(), $"wvac-s2-synthetic-{Guid.NewGuid():N}");
        bool writeBeforeMutation = false;
        bool freshProcessResume = false;
        bool freshPrivateSelectors = false;
        bool retryRejected = false;
        bool concurrentBeginRejected = false;
        bool reconciledForwardRejected = false;
        bool exclusiveLockRejected = false;
        bool unknownForwardRejected = false;
        bool rollbackAfterUnknown = false;
        bool unknownPreserved = false;
        bool crossCardSwapRejected = false;
        bool strictPrivateShapeRejected = false;
        bool orphanMachineKeyDetected = false;
        bool forwardClosureMatrix = false;
        bool finalRestorationBlocked = false;
        bool staleRevisionRejected = false;
        bool l0ActionPlannerMatrix = false;
        bool l0CoordinatorShellMatrix = false;
        bool l0ProductionCompositionMatrix = false;
        bool ownerVerifiedApprovalMatrix = false;
        bool witnessedConnectionMatrix = false;
        bool witnessedArtifactCandidateMatrix = false;
        bool witnessedRecoveryMatrix = false;
        bool witnessedProcessMatrix = false;
        bool witnessedOwnershipBridgeMatrix = false;
        bool namespaceFixtureMatrix = false;
        bool witnessedModuleAssociationMatrix = false;
        bool witnessedPostChildCustodyMatrix = false;
        bool witnessedPreparationCapsuleMatrix = false;
        bool securityReadbackSoftwareMatrix = false;
        bool runnerSecurityObservationSyntheticMatrix = false;
        bool witnessedSecurityCustodyMatrix = false;
        bool cleanupReadBack = false;
        try
        {
            RecoveryCardStore store = new(root);
            string runId = Guid.NewGuid().ToString("D");
            RecoveryCard card = RecoveryCard.Create(Request(runId));
            store.Create(card);
            card = store.Load(runId);
            card.Begin("security_prepare");
            store.Save(card);
            writeBeforeMutation = store.Load(runId).Payload.Steps[0].State == RecoveryCard.Started;
            try
            {
                card.Begin("security_prepare");
            }
            catch (GateS2Exception exception) when (exception.Reason == "forward_retry_forbidden")
            {
                retryRejected = true;
            }
            try
            {
                card.Begin("reboot_after_security_prepare");
            }
            catch (GateS2Exception exception) when (exception.Reason == "operation_in_progress")
            {
                concurrentBeginRejected = true;
            }

            freshProcessResume = RunFreshProcess(root, runId, "selftest-resume",
                "fresh_process_reconciled");
            card = store.Load(runId);
            if (card.Payload.Steps[0].State != RecoveryCard.Completed ||
                !card.UnresolvedObligations().Contains("security_prepare"))
            {
                throw new GateS2Exception("fresh_process_state_mismatch");
            }
            try
            {
                card.Begin("reboot_after_security_prepare");
            }
            catch (GateS2Exception exception) when (exception.Reason == "forward_closed")
            {
                reconciledForwardRejected = true;
            }
            for (int index = RecoveryCard.ForwardOperationCount;
                 index < RecoveryCard.Operations.Count; index++)
            {
                RecoveryOperationDefinition definition = RecoveryCard.Operations[index];
                card.Begin(definition.Name);
                card.Complete(definition.Name, false, PrivateEvidence(definition.Name, runId));
                store.Save(card);
                card = store.Load(runId);
            }
            card.AddRestorationSample(StableRestoration);
            store.Save(card);
            card = store.Load(runId);
            card.AddRestorationSample(StableRestoration);
            store.Save(card);
            card = store.Load(runId);
            if (!card.CleanupAllowed) throw new GateS2Exception("early_cleanup_precondition_failure");
            store.Cleanup(card);
            bool earlyCleanupReadBack = !Directory.Exists(Path.Combine(root, runId));

            string fullRunId = Guid.NewGuid().ToString("D");
            card = RecoveryCard.Create(Request(fullRunId));
            store.Create(card);
            card = store.Load(fullRunId);
            for (int index = 0; index <= 3; index++)
            {
                RecoveryOperationDefinition definition = RecoveryCard.Operations[index];
                card.Begin(definition.Name);
                bool obligation = definition.Name is "security_prepare" or
                    "certificate_create" or "driver_install";
                card.Complete(definition.Name, obligation,
                    PrivateEvidence(definition.Name, fullRunId));
                store.Save(card);
                card = store.Load(fullRunId);
            }
            freshPrivateSelectors = RunFreshProcess(root, fullRunId,
                "selftest-private-consume", "fresh_private_selectors_recovered");

            for (int index = 4; index < RecoveryCard.Operations.Count; index++)
            {
                RecoveryOperationDefinition definition = RecoveryCard.Operations[index];
                card.Begin(definition.Name);
                bool obligation = definition.Name == "wvac_audio_adjust";
                card.Complete(definition.Name, obligation,
                    PrivateEvidence(definition.Name, fullRunId));
                store.Save(card);
                card = store.Load(fullRunId);
            }
            card.AddRestorationSample(StableRestoration);
            store.Save(card);
            card = store.Load(fullRunId);
            card.AddRestorationSample(StableRestoration);
            store.Save(card);
            card = store.Load(fullRunId);
            if (!card.CleanupAllowed || card.UnresolvedObligations().Count != 0)
            {
                throw new GateS2Exception("cleanup_precondition_failure");
            }
            store.Cleanup(card);
            cleanupReadBack = earlyCleanupReadBack &&
                              !Directory.Exists(Path.Combine(root, fullRunId));

            string lockRunId = Guid.NewGuid().ToString("D");
            RecoveryCard lockCard = RecoveryCard.Create(Request(lockRunId));
            store.Create(lockCard);
            using (store.AcquireLease(lockRunId))
            {
                exclusiveLockRejected = RunLockContentionProcess(root, lockRunId);
            }

            string unknownRunId = Guid.NewGuid().ToString("D");
            RecoveryCard unknown = RecoveryCard.Create(Request(unknownRunId));
            store.Create(unknown);
            unknown = store.Load(unknownRunId);
            unknown.Begin("security_prepare");
            store.Save(unknown);
            unknown = store.Load(unknownRunId);
            unknown.Reconcile("security_prepare", RecoveryCard.OutcomeUnknown, true,
                PrivateEvidence("security_prepare", unknownRunId));
            store.Save(unknown);
            unknown = store.Load(unknownRunId);
            try
            {
                unknown.Begin("reboot_after_security_prepare");
            }
            catch (GateS2Exception exception) when (
                exception.Reason == "forward_closed")
            {
                unknownForwardRejected = true;
            }
            unknown.Begin("wvac_audio_restore");
            unknown.Complete("wvac_audio_restore", false,
                PrivateEvidence("wvac_audio_restore", unknownRunId));
            store.Save(unknown);
            unknown = store.Load(unknownRunId);
            rollbackAfterUnknown = unknown.Payload.Steps[RecoveryCard.ForwardOperationCount].State ==
                                   RecoveryCard.Completed;
            try
            {
                store.Cleanup(unknown);
            }
            catch (GateS2Exception exception) when (exception.Reason == "cleanup_forbidden")
            {
                unknownPreserved = Directory.Exists(Path.Combine(root, unknownRunId));
            }

            string swapRunId = Guid.NewGuid().ToString("D");
            RecoveryCard swap = RecoveryCard.Create(Request(swapRunId));
            swap.Payload.ProtectedBaseline = unknown.Payload.ProtectedBaseline;
            try
            {
                swap.Validate();
            }
            catch (GateS2Exception exception) when (exception.Reason == "private_payload_invalid")
            {
                crossCardSwapRejected = true;
            }

            try
            {
                _ = RecoveryCard.Create(Request(Guid.NewGuid().ToString("D"),
                    Convert.ToBase64String(Encoding.UTF8.GetBytes("{}"))));
            }
            catch (GateS2Exception exception) when (exception.Reason == "private_payload_invalid")
            {
                strictPrivateShapeRejected = true;
            }

            orphanMachineKeyDetected = MachineKeyFamilyReader.CountFamilyNames(
                ["WVAC_Test_Key_0123456789abcdef0123456789abcdef", "unrelated-key"]) == 1;
            forwardClosureMatrix = RunForwardClosureMatrix(store);
            finalRestorationBlocked = RunFinalRestorationBlockTest(store);
            staleRevisionRejected = RunStaleRevisionTest(store);
            l0ActionPlannerMatrix = RunL0ActionPlannerTests(store);
            l0CoordinatorShellMatrix = L0CoordinatorShellSelfTests.Run(store);
            l0ProductionCompositionMatrix = L0ProductionCompositionSelfTests.Run(store);
            ownerVerifiedApprovalMatrix = FirstSoundOwnerApprovalV1SelfTests.Run(root);
            witnessedConnectionMatrix = WitnessedFirstSoundConnectionSelfTests.Run(store, root);
            witnessedArtifactCandidateMatrix = WitnessedArtifactCandidateSelfTests.Run(store, root);
            witnessedRecoveryMatrix = WitnessedRecoverySelfTests.Run(store, root);
            witnessedProcessMatrix = WitnessedProcessSessionSelfTests.Run(store, root);
            witnessedModuleAssociationMatrix = WitnessedModuleAssociationSelfTests.Run(store, root);
            witnessedOwnershipBridgeMatrix = WitnessedOwnershipBridgeSelfTests.Run(store, root);
            witnessedPostChildCustodyMatrix = WitnessedPostChildCustodySelfTests.Run(store, root);
            witnessedPreparationCapsuleMatrix = WitnessedPreparationCapsuleSelfTests.Run(store, root);
            securityReadbackSoftwareMatrix = SecurityReadbackSelfTests.Run(store);
            runnerSecurityObservationSyntheticMatrix = RunnerSecurityObservationSelfTests.Run(store, root);
            witnessedSecurityCustodyMatrix = WitnessedSecurityCustodySelfTests.Run(store, root);
            NamespaceFixtureSelfTests.Run();
            namespaceFixtureMatrix = true;

            bool passed = writeBeforeMutation && freshProcessResume && freshPrivateSelectors &&
                          retryRejected && concurrentBeginRejected && reconciledForwardRejected &&
                          exclusiveLockRejected && unknownForwardRejected &&
                          rollbackAfterUnknown && unknownPreserved && crossCardSwapRejected &&
                          strictPrivateShapeRejected && orphanMachineKeyDetected &&
                          forwardClosureMatrix && finalRestorationBlocked &&
                          staleRevisionRejected && l0ActionPlannerMatrix &&
                          l0CoordinatorShellMatrix && l0ProductionCompositionMatrix &&
                          ownerVerifiedApprovalMatrix && witnessedConnectionMatrix && witnessedArtifactCandidateMatrix &&
                          witnessedRecoveryMatrix && witnessedProcessMatrix && witnessedModuleAssociationMatrix && witnessedOwnershipBridgeMatrix && witnessedPostChildCustodyMatrix && witnessedPreparationCapsuleMatrix && securityReadbackSoftwareMatrix && runnerSecurityObservationSyntheticMatrix && namespaceFixtureMatrix &&
                          witnessedSecurityCustodyMatrix && cleanupReadBack;
            return new SelfTestResult(passed, passed ? "pass" : "assertion_failure", new
            {
                writeBeforeMutation,
                freshProcessResume,
                freshPrivateSelectorsRecovered = freshPrivateSelectors,
                startedStateReconciled = freshProcessResume,
                forwardRetryRejected = retryRejected,
                concurrentBeginRejected,
                reconciledForwardRejected,
                concurrentProcessLockRejected = exclusiveLockRejected,
                forwardAfterUnknownRejected = unknownForwardRejected,
                rollbackAfterUnknown,
                outcomeUnknownPreserved = unknownPreserved,
                crossCardPrivateSwapRejected = crossCardSwapRejected,
                strictPrivateShapeRejected,
                orphanMachineKeyDetectedSynthetic = orphanMachineKeyDetected,
                forwardClosureMatrix,
                finalRestorationBlockedByUnresolved = finalRestorationBlocked,
                staleRevisionRejected,
                l0ActionPlannerSyntheticMatrix = l0ActionPlannerMatrix,
                l0CoordinatorShellSyntheticMatrix = l0CoordinatorShellMatrix,
                l0ProductionCompositionDisabledSyntheticMatrix = l0ProductionCompositionMatrix,
                ownerVerifiedApprovalSyntheticMatrix = ownerVerifiedApprovalMatrix,
                witnessedFirstSoundConnectionSyntheticMatrix = witnessedConnectionMatrix,
                witnessedArtifactCandidateSyntheticMatrix = witnessedArtifactCandidateMatrix,
                witnessedRecoverySyntheticMatrix = witnessedRecoveryMatrix,
                witnessedProcessSyntheticMatrix = witnessedProcessMatrix,
                witnessedModuleAssociationSyntheticMatrix = witnessedModuleAssociationMatrix,
                witnessedOwnershipBridgeSyntheticMatrix = witnessedOwnershipBridgeMatrix,
                witnessedPostChildCustodySyntheticMatrix = witnessedPostChildCustodyMatrix,
                witnessedPreparationCapsuleSyntheticMatrix = witnessedPreparationCapsuleMatrix,
                securityReadbackSoftwareMatrix,
                runnerSecurityObservationSyntheticMatrix,
                witnessedSecurityCustodySyntheticMatrix = witnessedSecurityCustodyMatrix,
                securityManifestCandidateGraphSyntheticMatrix = witnessedSecurityCustodyMatrix,
                securityLoaderInputSyntaxSyntheticMatrix = witnessedSecurityCustodyMatrix,
                securityPublisherPolicyInputSyntheticMatrix = witnessedSecurityCustodyMatrix,
                securityDependencyClosureComplete = false,
                nativeSecurityCollectorConnected = false,
                namespaceFixtureSyntheticMatrix = namespaceFixtureMatrix,
                cleanupAbsenceReadBack = cleanupReadBack,
                dpapiCurrentUser = true,
                ownerSystemAcl = true,
                atomicWriteThrough = true,
                realRecoveryCardCreated = false,
            });
        }
        catch (GateS2Exception exception)
        {
            return new SelfTestResult(false, exception.Reason, new
            {
                writeBeforeMutation,
                freshProcessResume,
                freshPrivateSelectorsRecovered = freshPrivateSelectors,
                forwardRetryRejected = retryRejected,
                concurrentBeginRejected,
                reconciledForwardRejected,
                concurrentProcessLockRejected = exclusiveLockRejected,
                forwardAfterUnknownRejected = unknownForwardRejected,
                rollbackAfterUnknown,
                outcomeUnknownPreserved = unknownPreserved,
                crossCardPrivateSwapRejected = crossCardSwapRejected,
                strictPrivateShapeRejected,
                orphanMachineKeyDetectedSynthetic = orphanMachineKeyDetected,
                forwardClosureMatrix,
                finalRestorationBlockedByUnresolved = finalRestorationBlocked,
                staleRevisionRejected,
                l0ActionPlannerSyntheticMatrix = l0ActionPlannerMatrix,
                l0CoordinatorShellSyntheticMatrix = l0CoordinatorShellMatrix,
                ownerVerifiedApprovalSyntheticMatrix = ownerVerifiedApprovalMatrix,
                cleanupAbsenceReadBack = cleanupReadBack,
                realRecoveryCardCreated = false,
            });
        }
        finally
        {
            DeleteSyntheticRoot(root);
        }
    }

    internal static bool RunFreshProcess(string root, string runId, string command,
        string expectedState)
    {
        string executable = Environment.ProcessPath
            ?? throw new GateS2Exception("selftest_process_missing");
        ProcessStartInfo start = new(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.ArgumentList.Add(command);
        start.ArgumentList.Add(root);
        start.Environment["WVAC_S2_SYNTHETIC_CHILD"] = "1";
        using Process process = Process.Start(start)
            ?? throw new GateS2Exception("selftest_process_start_failure");
        process.StandardInput.Write(JsonSerializer.Serialize(new CardRunRequest(runId),
            new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
        process.StandardInput.Close();
        string output = process.StandardOutput.ReadToEnd();
        string error = process.StandardError.ReadToEnd();
        if (!process.WaitForExit(30_000) || process.ExitCode != 0 || error.Length != 0)
        {
            if (!process.HasExited) process.Kill(true);
            return false;
        }
        try
        {
            using JsonDocument document = JsonDocument.Parse(output);
            return document.RootElement.GetProperty("ok").GetBoolean() &&
                   document.RootElement.GetProperty("state").GetString() == expectedState;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool RunLockContentionProcess(string root, string runId)
    {
        string executable = Environment.ProcessPath
            ?? throw new GateS2Exception("selftest_process_missing");
        ProcessStartInfo start = new(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.ArgumentList.Add("selftest-lock-probe");
        start.ArgumentList.Add(root);
        start.Environment["WVAC_S2_SYNTHETIC_CHILD"] = "1";
        using Process process = Process.Start(start)
            ?? throw new GateS2Exception("selftest_process_start_failure");
        process.StandardInput.Write(JsonSerializer.Serialize(new CardRunRequest(runId),
            new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
        process.StandardInput.Close();
        string output = process.StandardOutput.ReadToEnd();
        string error = process.StandardError.ReadToEnd();
        if (!process.WaitForExit(30_000) || process.ExitCode == 0 || error.Length != 0)
        {
            if (!process.HasExited) process.Kill(true);
            return false;
        }
        try
        {
            using JsonDocument document = JsonDocument.Parse(output);
            return !document.RootElement.GetProperty("ok").GetBoolean() &&
                   document.RootElement.GetProperty("reason").GetString() == "card_busy";
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool RunForwardClosureMatrix(RecoveryCardStore store)
    {
        foreach (string resolution in new[] { RecoveryCard.Completed, RecoveryCard.OutcomeUnknown })
        {
            for (int stopIndex = 0; stopIndex < RecoveryCard.ForwardOperationCount; stopIndex++)
            {
                string runId = Guid.NewGuid().ToString("D");
                RecoveryCard card = RecoveryCard.Create(Request(runId));
                store.Create(card);
                card = store.Load(runId);
                for (int index = 0; index < stopIndex; index++)
                {
                    RecoveryOperationDefinition prior = RecoveryCard.Operations[index];
                    card.Begin(prior.Name);
                    card.Complete(prior.Name, CreatesObligation(prior.Name),
                        PrivateEvidence(prior.Name, runId));
                    store.Save(card);
                    card = store.Load(runId);
                }
                string operation = RecoveryCard.Operations[stopIndex].Name;
                card.Begin(operation);
                card.Reconcile(operation, resolution,
                    resolution == RecoveryCard.OutcomeUnknown || CreatesObligation(operation),
                    PrivateEvidence(operation, runId));
                store.Save(card);
                card = store.Load(runId);
                if (!card.Payload.ForwardClosed) return false;
                if (stopIndex + 1 < RecoveryCard.ForwardOperationCount)
                {
                    try
                    {
                        card.Begin(RecoveryCard.Operations[stopIndex + 1].Name);
                        return false;
                    }
                    catch (GateS2Exception exception) when (exception.Reason == "forward_closed")
                    {
                    }
                }
                card.Begin(RecoveryCard.Operations[RecoveryCard.ForwardOperationCount].Name);
            }
        }
        return true;
    }

    private static bool RunFinalRestorationBlockTest(RecoveryCardStore store)
    {
        string runId = Guid.NewGuid().ToString("D");
        RecoveryCard card = RecoveryCard.Create(Request(runId));
        store.Create(card);
        card = store.Load(runId);
        for (int index = 0; index < RecoveryCard.ForwardOperationCount - 1; index++)
        {
            string operation = RecoveryCard.Operations[index].Name;
            card.Begin(operation);
            card.Complete(operation, CreatesObligation(operation),
                PrivateEvidence(operation, runId));
            store.Save(card);
            card = store.Load(runId);
        }
        string firstSound = RecoveryCard.Operations[RecoveryCard.ForwardOperationCount - 1].Name;
        card.Begin(firstSound);
        card.Reconcile(firstSound, RecoveryCard.OutcomeUnknown, true,
            PrivateEvidence(firstSound, runId));
        for (int index = RecoveryCard.ForwardOperationCount;
             index < RecoveryCard.Operations.Count - 1; index++)
        {
            string recovery = RecoveryCard.Operations[index].Name;
            card.Begin(recovery);
            card.Complete(recovery, false, PrivateEvidence(recovery, runId));
        }
        try
        {
            card.Begin("final_restoration");
            return false;
        }
        catch (GateS2Exception exception) when (exception.Reason == "unresolved_obligations")
        {
            return true;
        }
    }

    private static bool RunStaleRevisionTest(RecoveryCardStore store)
    {
        string runId = Guid.NewGuid().ToString("D");
        store.Create(RecoveryCard.Create(Request(runId)));
        RecoveryCard first = store.Load(runId);
        RecoveryCard stale = store.Load(runId);
        first.Begin("security_prepare");
        store.Save(first);
        stale.Begin("security_prepare");
        try
        {
            store.Save(stale);
            return false;
        }
        catch (GateS2Exception exception) when (exception.Reason == "stale_card_revision")
        {
            return store.Load(runId).Payload.Steps[0].State == RecoveryCard.Started;
        }
    }

    private static bool RunL0ActionPlannerTests(RecoveryCardStore store) =>
        RunL0ForwardPlannerOrderTest(store) &&
        RunL0KnownFailureRecoveryPlannerTest(store) &&
        RunL0EarlyUnknownOutcomePlannerTest(store) &&
        RunL0UnresolvedUnknownBlockTest(store) &&
        RunL0FinalSamplingObligationGuardTest(store);

    private static bool RunL0ForwardPlannerOrderTest(RecoveryCardStore store)
    {
        string runId = Guid.NewGuid().ToString("D");
        RecoveryCard card = RecoveryCard.Create(Request(runId));
        store.Create(card);
        card = store.Load(runId);

        for (int index = 0; index < RecoveryCard.ForwardOperationCount; index++)
        {
            string operation = RecoveryCard.Operations[index].Name;
            if (!ExpectPlannerDecision(store, card, runId, L0ActionKind.BeginForward,
                    operation, "next_forward_operation"))
            {
                return false;
            }

            card.Begin(operation);
            store.Save(card);
            card = store.Load(runId);
            if (!ExpectPlannerDecision(store, card, runId, L0ActionKind.ReconcileStarted,
                    operation, "started_operation_requires_reconciliation"))
            {
                return false;
            }

            card.Complete(operation, CreatesObligation(operation),
                PrivateEvidence(operation, runId));
            store.Save(card);
            card = store.Load(runId);
        }

        return ExpectPlannerDecision(store, card, runId, L0ActionKind.BeginRecovery,
            RecoveryCard.Operations[RecoveryCard.ForwardOperationCount].Name,
            "next_recovery_operation");
    }

    private static bool RunL0KnownFailureRecoveryPlannerTest(RecoveryCardStore store)
    {
        string runId = Guid.NewGuid().ToString("D");
        RecoveryCard card = RecoveryCard.Create(Request(runId));
        store.Create(card);
        card = store.Load(runId);

        const int knownFailureIndex = 2;
        for (int index = 0; index <= knownFailureIndex; index++)
        {
            string operation = RecoveryCard.Operations[index].Name;
            card.Begin(operation);
            if (index == knownFailureIndex)
            {
                card.Reconcile(operation, RecoveryCard.Completed,
                    CreatesObligation(operation), PrivateEvidence(operation, runId));
            }
            else
            {
                card.Complete(operation, CreatesObligation(operation),
                    PrivateEvidence(operation, runId));
            }
            store.Save(card);
            card = store.Load(runId);
        }

        if (!card.Payload.ForwardClosed ||
            card.Payload.Steps.Skip(knownFailureIndex + 1)
                .Take(RecoveryCard.ForwardOperationCount - knownFailureIndex - 1)
                .Any(step => step.State != RecoveryCard.NotStarted))
        {
            return false;
        }

        for (int index = RecoveryCard.ForwardOperationCount;
             index < RecoveryCard.Operations.Count - 1; index++)
        {
            string operation = RecoveryCard.Operations[index].Name;
            if (!ExpectPlannerDecision(store, card, runId, L0ActionKind.BeginRecovery,
                    operation, "next_recovery_operation"))
            {
                return false;
            }

            card.Begin(operation);
            store.Save(card);
            card = store.Load(runId);
            if (!ExpectPlannerDecision(store, card, runId, L0ActionKind.ReconcileStarted,
                    operation, "started_operation_requires_reconciliation"))
            {
                return false;
            }

            card.Complete(operation, false, PrivateEvidence(operation, runId));
            store.Save(card);
            card = store.Load(runId);
        }

        const string finalOperation = "final_restoration";
        if (card.UnresolvedObligations().Count != 0 ||
            !ExpectPlannerDecision(store, card, runId, L0ActionKind.BeginRecovery,
                finalOperation, "next_recovery_operation"))
        {
            return false;
        }

        card.Begin(finalOperation);
        store.Save(card);
        card = store.Load(runId);
        if (!ExpectPlannerDecision(store, card, runId, L0ActionKind.ReconcileStarted,
                finalOperation, "started_operation_requires_reconciliation"))
        {
            return false;
        }

        card.Complete(finalOperation, false, PrivateEvidence(finalOperation, runId));
        store.Save(card);
        card = store.Load(runId);
        if (!ExpectPlannerDecision(store, card, runId, L0ActionKind.CollectRestorationSample,
                finalOperation, "restoration_sample_required"))
        {
            return false;
        }

        card.AddRestorationSample(StableRestoration);
        store.Save(card);
        card = store.Load(runId);
        if (!ExpectPlannerDecision(store, card, runId, L0ActionKind.CollectRestorationSample,
                finalOperation, "restoration_sample_required"))
        {
            return false;
        }

        card.AddRestorationSample(StableRestoration);
        store.Save(card);
        card = store.Load(runId);
        return ExpectPlannerDecision(store, card, runId, L0ActionKind.Cleanup, null,
            "cleanup_ready");
    }

    private static bool RunL0EarlyUnknownOutcomePlannerTest(RecoveryCardStore store)
    {
        string runId = Guid.NewGuid().ToString("D");
        RecoveryCard card = RecoveryCard.Create(Request(runId));
        store.Create(card);
        card = store.Load(runId);

        const int unknownIndex = 3;
        for (int index = 0; index < unknownIndex; index++)
        {
            string operation = RecoveryCard.Operations[index].Name;
            card.Begin(operation);
            card.Complete(operation, CreatesObligation(operation),
                PrivateEvidence(operation, runId));
        }

        string unknownOperation = RecoveryCard.Operations[unknownIndex].Name;
        card.Begin(unknownOperation);
        card.Reconcile(unknownOperation, RecoveryCard.OutcomeUnknown, true,
            PrivateEvidence(unknownOperation, runId));
        store.Save(card);
        card = store.Load(runId);

        return card.Payload.Steps.Skip(unknownIndex + 1)
                   .Take(RecoveryCard.ForwardOperationCount - unknownIndex - 1)
                   .All(step => step.State == RecoveryCard.NotStarted) &&
               ExpectPlannerDecision(store, card, runId, L0ActionKind.BeginRecovery,
                   RecoveryCard.Operations[RecoveryCard.ForwardOperationCount].Name,
                   "next_recovery_operation");
    }

    private static bool RunL0UnresolvedUnknownBlockTest(RecoveryCardStore store)
    {
        string runId = Guid.NewGuid().ToString("D");
        RecoveryCard card = RecoveryCard.Create(Request(runId));
        store.Create(card);
        card = store.Load(runId);

        for (int index = 0; index < RecoveryCard.ForwardOperationCount - 1; index++)
        {
            string operation = RecoveryCard.Operations[index].Name;
            card.Begin(operation);
            card.Complete(operation, CreatesObligation(operation),
                PrivateEvidence(operation, runId));
            store.Save(card);
            card = store.Load(runId);
        }

        string unknownOperation = RecoveryCard.Operations[RecoveryCard.ForwardOperationCount - 1].Name;
        card.Begin(unknownOperation);
        card.Reconcile(unknownOperation, RecoveryCard.OutcomeUnknown, true,
            PrivateEvidence(unknownOperation, runId));
        store.Save(card);
        card = store.Load(runId);
        if (!ExpectPlannerDecision(store, card, runId, L0ActionKind.BeginRecovery,
                RecoveryCard.Operations[RecoveryCard.ForwardOperationCount].Name,
                "next_recovery_operation"))
        {
            return false;
        }

        for (int index = RecoveryCard.ForwardOperationCount;
             index < RecoveryCard.Operations.Count - 1; index++)
        {
            string operation = RecoveryCard.Operations[index].Name;
            card.Begin(operation);
            card.Complete(operation, false, PrivateEvidence(operation, runId));
            store.Save(card);
            card = store.Load(runId);
        }

        return card.UnresolvedObligations().Contains(unknownOperation) &&
               ExpectPlannerDecision(store, card, runId, L0ActionKind.Blocked, null,
                   "unresolved_obligations");
    }

    private static bool RunL0FinalSamplingObligationGuardTest(RecoveryCardStore store)
    {
        string runId = Guid.NewGuid().ToString("D");
        RecoveryCard finalReady = RecoveryCard.Create(Request(runId));
        RecoveryCard unknownSource = RecoveryCard.Create(Request(runId));

        for (int index = 0; index < RecoveryCard.ForwardOperationCount; index++)
        {
            string operation = RecoveryCard.Operations[index].Name;
            foreach (RecoveryCard card in new[] { finalReady, unknownSource })
            {
                card.Begin(operation);
                card.Complete(operation, CreatesObligation(operation),
                    PrivateEvidence(operation, runId));
            }
        }

        int penultimateIndex = RecoveryCard.Operations.Count - 2;
        for (int index = RecoveryCard.ForwardOperationCount; index < penultimateIndex; index++)
        {
            string operation = RecoveryCard.Operations[index].Name;
            foreach (RecoveryCard card in new[] { finalReady, unknownSource })
            {
                card.Begin(operation);
                card.Complete(operation, false, PrivateEvidence(operation, runId));
            }
        }

        string penultimate = RecoveryCard.Operations[penultimateIndex].Name;
        finalReady.Begin(penultimate);
        finalReady.Complete(penultimate, false, PrivateEvidence(penultimate, runId));
        string finalOperation = RecoveryCard.Operations[^1].Name;
        finalReady.Begin(finalOperation);
        finalReady.Complete(finalOperation, false, PrivateEvidence(finalOperation, runId));

        unknownSource.Begin(penultimate);
        unknownSource.Reconcile(penultimate, RecoveryCard.OutcomeUnknown, true,
            PrivateEvidence(penultimate, runId));
        RecoveryStep unknown = unknownSource.Payload.Steps[penultimateIndex];
        RecoveryStep target = finalReady.Payload.Steps[penultimateIndex];
        target.State = unknown.State;
        target.ObligationCreated = unknown.ObligationCreated;
        target.ProtectedEvidence = unknown.ProtectedEvidence;

        finalReady.Validate();
        store.Create(finalReady);
        finalReady = store.Load(runId);
        return ExpectPlannerDecision(store, finalReady, runId, L0ActionKind.Blocked, null,
            "unresolved_obligations");
    }

    private static bool ExpectPlannerDecision(RecoveryCardStore store, RecoveryCard card,
        string runId, L0ActionKind kind, string? operation, string reason)
    {
        L0ActionDecision expected = new(kind, operation, reason);
        string currentBefore = JsonSerializer.Serialize(card.Payload);
        L0ActionDecision current = L0ActionPlanner.Decide(card);
        string currentAfter = JsonSerializer.Serialize(card.Payload);
        RecoveryCard fresh = store.Load(runId);
        string freshBefore = JsonSerializer.Serialize(fresh.Payload);
        L0ActionDecision reloaded = L0ActionPlanner.Decide(fresh);
        string freshAfter = JsonSerializer.Serialize(fresh.Payload);
        return current == expected && reloaded == expected && current == reloaded &&
               currentBefore == currentAfter && freshBefore == freshAfter &&
               PlannerPublicDetailsAreSafe(current, runId);
    }

    private static bool PlannerPublicDetailsAreSafe(L0ActionDecision decision, string runId)
    {
        string json = JsonSerializer.Serialize(decision.PublicDetails);
        using JsonDocument document = JsonDocument.Parse(json);
        HashSet<string> properties = document.RootElement.EnumerateObject()
            .Select(property => property.Name).ToHashSet(StringComparer.Ordinal);
        return properties.SetEquals(["action", "operation", "reason"]) &&
               !json.Contains(runId, StringComparison.OrdinalIgnoreCase) &&
               !json.Contains(SyntheticTargetEndpointIds[0], StringComparison.Ordinal) &&
               !json.Contains(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase) &&
               !json.Contains("selector", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool CreatesObligation(string operation) =>
        operation is "security_prepare" or "certificate_create" or "driver_install" or
            "wvac_audio_adjust";

    internal static CardInitRequest Request(string runId, string? privatePayload = null) => new(
        runId, SourceCommit, SourceTree, ManifestSha, ApprovalSha,
        privatePayload ?? PrivateRecoveryCodec.EncodeRequest(PrivatePayload(runId)));

    private static PrivateRecoveryPayloadV1 PrivatePayload(string runId)
    {
        List<PrivateEndpointControlV1> endpoints =
        [
            new()
            {
                EndpointId = "baseline-render-endpoint",
                MasterVolumeScalar = 0.42,
                Muted = false,
            },
            new()
            {
                EndpointId = "baseline-recording-endpoint",
                MasterVolumeScalar = 0.73,
                Muted = true,
            },
        ];
        return new PrivateRecoveryPayloadV1
        {
            Code = PrivateRecoveryPayloadV1.PayloadCode,
            Version = 1,
            RunId = runId,
            SourceCommit = SourceCommit,
            SourceTree = SourceTree,
            ArtifactManifestSha256 = ManifestSha,
            ApprovalDigest = ApprovalSha,
            Artifacts = new PrivateArtifactSetV1
            {
                InfSha256 = PrivateArtifactSetV1.ExpectedInfSha256,
                CatSha256 = PrivateArtifactSetV1.ExpectedCatSha256,
                SysSha256 = PrivateArtifactSetV1.ExpectedSysSha256,
            },
            SecurityBaseline = new PrivateSecurityBaselineV1
            {
                BootIdentity = "synthetic-boot-identity",
                BitLockerVolumeIdentity = "synthetic-volume-identity",
                BitLockerProtection = "on",
                SecureBoot = true,
                BcdTestSigning = false,
                BcdNoIntegrityChecks = false,
                HvciConfigured = true,
                HvciRunning = true,
            },
            AudioBaseline = new PrivateAudioBaselineV1
            {
                DefaultRoles =
                [
                    Role("playback", "console", endpoints[0].EndpointId),
                    Role("playback", "multimedia", endpoints[0].EndpointId),
                    Role("playback", "communications", endpoints[0].EndpointId),
                    Role("recording", "console", endpoints[1].EndpointId),
                    Role("recording", "multimedia", endpoints[1].EndpointId),
                    Role("recording", "communications", endpoints[1].EndpointId),
                ],
                ActiveEndpoints = endpoints,
            },
            PlannedSelectors = new PrivatePlannedSelectorsV1
            {
                DeviceInstanceId = ExpectedDeviceInstanceId(runId),
                HardwareId = "Root\\FukaminVirtualAudioCable",
                ServiceName = "wvac",
                CertificateSubject = $"CN=WVAC Test {runId}",
                CertificateFriendlyName = $"WVAC Test {runId}",
                CertificateKeyContainerName = "WVAC_Test_Key_" +
                    runId.Replace("-", string.Empty, StringComparison.Ordinal),
            },
        };
    }

    private static PrivateDefaultAudioRoleV1 Role(string flow, string role, string endpointId) =>
        new() { Flow = flow, Role = role, EndpointId = endpointId };

    internal static string ExpectedDeviceInstanceId(string runId) =>
        "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
        runId.Replace("-", string.Empty, StringComparison.Ordinal).ToUpperInvariant();

    internal static string PrivateEvidence(string operation, string runId)
    {
        PrivateStepSelectorsV1 selectors = new()
        {
            CertificateThumbprint = null,
            CertificatePublicDerSha256 = null,
            DeviceInstanceId = null,
            PublishedInf = null,
            InstalledInfSha256 = null,
            TargetEndpointIds = null,
            AudioEndpointId = null,
        };
        if (operation == "certificate_create")
        {
            selectors.CertificateThumbprint = new string('A', 40);
            selectors.CertificatePublicDerSha256 =
                "abababababababababababababababababababababababababababababababab";
        }
        else if (operation == "driver_install")
        {
            selectors.DeviceInstanceId = ExpectedDeviceInstanceId(runId);
            selectors.PublishedInf = SyntheticPublishedInf;
            selectors.InstalledInfSha256 = PrivateArtifactSetV1.ExpectedInfSha256;
            selectors.TargetEndpointIds = [.. SyntheticTargetEndpointIds];
        }
        else if (operation == "wvac_audio_adjust")
        {
            selectors.AudioEndpointId = SyntheticTargetEndpointIds[0];
        }
        PrivateStepEvidenceV1 evidence = new()
        {
            Code = PrivateStepEvidenceV1.EvidenceCode,
            Version = 1,
            RunId = runId,
            SourceCommit = SourceCommit,
            SourceTree = SourceTree,
            ArtifactManifestSha256 = ManifestSha,
            ApprovalDigest = ApprovalSha,
            Operation = operation,
            ReadbackSha256 = RecoveryCard.Sha256Hex(Encoding.UTF8.GetBytes(
                $"synthetic-readback:{operation}")),
            Selectors = selectors,
        };
        return PrivateRecoveryCodec.EncodeRequest(evidence);
    }

    internal static void DeleteSyntheticRoot(string root)
    {
        string full = Path.GetFullPath(root);
        string temp = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar) +
                      Path.DirectorySeparatorChar;
        if (!full.StartsWith(temp, StringComparison.OrdinalIgnoreCase) ||
            !Path.GetFileName(full).StartsWith("wvac-s2-synthetic-", StringComparison.Ordinal))
        {
            return;
        }
        if (Directory.Exists(full))
        {
            // This root was generated by this invocation only. Never traverse a substituted link.
            Stack<string> pending = new(); pending.Push(full);
            while (pending.TryPop(out string? directory))
            {
                if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
                    throw new GateS2Exception("synthetic_cleanup_reparse_rejected");
                foreach (string entry in Directory.GetFileSystemEntries(directory))
                {
                    var attributes = File.GetAttributes(entry);
                    if ((attributes & FileAttributes.ReparsePoint) != 0)
                        throw new GateS2Exception("synthetic_cleanup_reparse_rejected");
                    if ((attributes & FileAttributes.Directory) != 0) pending.Push(entry);
                }
            }
            Directory.Delete(full, true);
            if (Directory.Exists(full)) throw new GateS2Exception("synthetic_cleanup_readback_failure");
        }
    }
}
