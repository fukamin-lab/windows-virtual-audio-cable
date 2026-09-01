namespace Wvac.ProofOperator;

internal static class FutureTpmNvRecoveryProtocolV2SelfTests
{
    private const string RunId = "11111111-2222-4333-8444-555555555555";
    private const string GrantId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    private const string Target =
        "1111111111111111111111111111111111111111111111111111111111111111";
    private const string Marker =
        "2222222222222222222222222222222222222222222222222222222222222222";
    private const string Surface =
        "3333333333333333333333333333333333333333333333333333333333333333";
    private const string Evidence =
        "4444444444444444444444444444444444444444444444444444444444444444";
    private const string Response =
        "5555555555555555555555555555555555555555555555555555555555555555";
    private const string CapabilityId =
        "77777777-8888-4999-8aaa-bbbbbbbbbbbb";

    internal static void Run()
    {
        OwnerApprovalSecurityProfilesAreExplicitAndDisabled();
        MissingResponseIsOutcomeUnknown();
        KnownResponseCannotBeDowngradedToOutcomeUnknown();
        ExplicitTpmRejectionNeverAuthorizesRecovery();
        PreSubmitRejectionCannotAuthorizeExistingIndex();
        PresentAfterLostResponseRequiresRunOwnership();
        MatchingFixedPublicAreaWithoutMarkerIsNotOwnership();
        ExactOwnershipStillRequiresRecoveryApproval();
        ExactApprovedRecoverySurfaceIsBoundOnce();
        RecoveryCapabilityConsumptionOutcomeUnknownFreezes();
        ResponseReceivedButNotDurableFreezes();
        InterruptedReconciliationFreezes();
        LegacyV1ResidualCannotBeAdopted();
    }

    private static void OwnerApprovalSecurityProfilesAreExplicitAndDisabled()
    {
        OwnerApprovalSecurityProfilesV2.RequireProductionUnavailable();
        OwnerApprovalSecurityProfileV2 managed =
            OwnerApprovalSecurityProfilesV2.ManagedLocalCandidate;
        Require(managed.RequiresSignedV4Grant);
        Require(managed.RequiresNonExportablePlatformP256Key);
        Require(managed.RequiresDurableCreateNewClaim);
        Require(managed.RequiresProtectedJournal);
        Require(managed.RollbackResistance ==
            OwnerApprovalRollbackResistanceV2.ProtectedLocalStateOnly);
        Require(!managed.ClaimsFullVolumeOrImageRollbackResistance);
        Require(!managed.ProductionEnabled);
        OwnerApprovalSecurityProfileV2 improperlyEnabled = managed with
        {
            ProductionEnabled = true,
        };
        RequireThrowsInvalidRequest(improperlyEnabled.Validate);

        OwnerApprovalSecurityProfileV2 rawNv =
            OwnerApprovalSecurityProfilesV2.RawTpmNvResearchCandidate;
        Require(rawNv.RollbackResistance ==
            OwnerApprovalRollbackResistanceV2.HardwareMonotonicResearchOnly);
        Require(!rawNv.ClaimsFullVolumeOrImageRollbackResistance);
        Require(!rawNv.ProductionEnabled);
    }

    private static void MissingResponseIsOutcomeUnknown()
    {
        FutureTpmNvMutationIntentV2 intent = Intent();
        var outcome = new FutureTpmNvMutationOutcomeV2(
            intent.IntentSha256(),
            FutureTpmNvMutationClassificationV2.OutcomeUnknown,
            SubmitAttempted: true,
            TbsResult: null,
            TpmResponseCode: null,
            ResponseSha256: null,
            DurableBeforeDecision: true);
        Require(FutureTpmNvRecoveryProtocolV2.Evaluate(
            intent,
            outcome,
            Ownership(intent, FutureTpmNvOwnershipStateV2.Absent)) ==
            FutureTpmNvRecoveryDecisionV2.StopOutcomeUnknown);
    }

    private static void ExplicitTpmRejectionNeverAuthorizesRecovery()
    {
        FutureTpmNvMutationIntentV2 intent = Intent();
        var outcome = new FutureTpmNvMutationOutcomeV2(
            intent.IntentSha256(),
            FutureTpmNvMutationClassificationV2.ExplicitRejected,
            SubmitAttempted: true,
            TbsResult: TpmV1.TBS_SUCCESS,
            TpmResponseCode: TpmV1.TPM_RC_NV_AUTHORIZATION,
            ResponseSha256: Response,
            DurableBeforeDecision: true);
        FutureTpmNvOwnershipProofV2 owned = Ownership(
            intent, FutureTpmNvOwnershipStateV2.ExactRunOwned);
        FutureTpmNvRecoveryAuthorizationV2 authorization = Authorization(
            intent, outcome, owned, Surface);
        Require(FutureTpmNvRecoveryProtocolV2.Evaluate(
            intent, outcome, owned, authorization) ==
            FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident);
    }

    private static void KnownResponseCannotBeDowngradedToOutcomeUnknown()
    {
        FutureTpmNvMutationIntentV2 intent = Intent();
        var misclassified = new FutureTpmNvMutationOutcomeV2(
            intent.IntentSha256(),
            FutureTpmNvMutationClassificationV2.OutcomeUnknown,
            SubmitAttempted: true,
            TbsResult: TpmV1.TBS_SUCCESS,
            TpmResponseCode: TpmV1.TPM_RC_NV_AUTHORIZATION,
            ResponseSha256: Response,
            DurableBeforeDecision: true);
        RequireThrowsInvalidRequest(misclassified.Validate);

        RequireThrowsInvalidRequest((misclassified with
        {
            TpmResponseCode = TpmV1.TPM_RC_SUCCESS,
        }).Validate);
    }

    private static void PreSubmitRejectionCannotAuthorizeExistingIndex()
    {
        FutureTpmNvMutationIntentV2 intent = Intent();
        var outcome = new FutureTpmNvMutationOutcomeV2(
            intent.IntentSha256(),
            FutureTpmNvMutationClassificationV2.ExplicitRejected,
            SubmitAttempted: false,
            TbsResult: null,
            TpmResponseCode: null,
            ResponseSha256: null,
            DurableBeforeDecision: true);
        FutureTpmNvOwnershipProofV2 owned = Ownership(
            intent, FutureTpmNvOwnershipStateV2.ExactRunOwned);
        var store = new FakeRecoveryCapabilityStoreV2();
        Require(FutureTpmNvRecoveryProtocolV2.Evaluate(
            intent,
            outcome,
            owned,
            Authorization(intent, outcome, owned, Surface),
            store) == FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident);
        Require(store.AttemptCount == 0);
    }

    private static void PresentAfterLostResponseRequiresRunOwnership()
    {
        FutureTpmNvMutationIntentV2 intent = Intent();
        FutureTpmNvMutationOutcomeV2 outcome = UnknownAfterSubmit(intent);
        Require(FutureTpmNvRecoveryProtocolV2.Evaluate(
            intent,
            outcome,
            Ownership(
                intent,
                FutureTpmNvOwnershipStateV2.PresentWithoutRunOwnership)) ==
            FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident);
    }

    private static void MatchingFixedPublicAreaWithoutMarkerIsNotOwnership()
    {
        FutureTpmNvMutationIntentV2 intent = Intent();
        var proof = new FutureTpmNvOwnershipProofV2(
            intent.IntentSha256(),
            FutureTpmNvOwnershipStateV2.PresentWithoutRunOwnership,
            intent.ExactTargetSha256,
            RunOwnershipMarkerSha256: null,
            Evidence,
            DurableReadBack: true);
        Require(FutureTpmNvRecoveryProtocolV2.Evaluate(
            intent, UnknownAfterSubmit(intent), proof) ==
            FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident);
    }

    private static void ExactOwnershipStillRequiresRecoveryApproval()
    {
        FutureTpmNvMutationIntentV2 intent = Intent();
        Require(FutureTpmNvRecoveryProtocolV2.Evaluate(
            intent,
            UnknownAfterSubmit(intent),
            Ownership(intent, FutureTpmNvOwnershipStateV2.ExactRunOwned)) ==
            FutureTpmNvRecoveryDecisionV2.RecoveryApprovalRequired);
    }

    private static void ExactApprovedRecoverySurfaceIsBoundOnce()
    {
        FutureTpmNvMutationIntentV2 intent = Intent();
        FutureTpmNvMutationOutcomeV2 outcome = UnknownAfterSubmit(intent);
        FutureTpmNvOwnershipProofV2 proof = Ownership(
            intent, FutureTpmNvOwnershipStateV2.ExactRunOwned);
        var store = new FakeRecoveryCapabilityStoreV2();
        FutureTpmNvRecoveryAuthorizationV2 authorization = Authorization(
            intent, outcome, proof, Surface);

        Require(FutureTpmNvRecoveryProtocolV2.Evaluate(
            intent,
            outcome,
            proof,
            Authorization(
                intent,
                outcome,
                proof,
                "6666666666666666666666666666666666666666666666666666666666666666"),
            store) == FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident);
        Require(store.AttemptCount == 0);

        Require(FutureTpmNvRecoveryProtocolV2.Evaluate(
            intent,
            outcome,
            proof,
            authorization,
            store) ==
            FutureTpmNvRecoveryDecisionV2.ApprovedRecoverySurface);

        Require(FutureTpmNvRecoveryProtocolV2.Evaluate(
            intent,
            outcome,
            proof,
            authorization,
            store) ==
            FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident);
        Require(store.AttemptCount == 2);
    }

    private static void RecoveryCapabilityConsumptionOutcomeUnknownFreezes()
    {
        FutureTpmNvMutationIntentV2 intent = Intent();
        FutureTpmNvMutationOutcomeV2 outcome = UnknownAfterSubmit(intent);
        FutureTpmNvOwnershipProofV2 proof = Ownership(
            intent, FutureTpmNvOwnershipStateV2.ExactRunOwned);
        var store = new FakeRecoveryCapabilityStoreV2(
            forceOutcomeUnknown: true);
        Require(FutureTpmNvRecoveryProtocolV2.Evaluate(
            intent,
            outcome,
            proof,
            Authorization(intent, outcome, proof, Surface),
            store) == FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident);
        Require(store.AttemptCount == 1);
    }

    private static void ResponseReceivedButNotDurableFreezes()
    {
        FutureTpmNvMutationIntentV2 intent = Intent();
        var outcome = new FutureTpmNvMutationOutcomeV2(
            intent.IntentSha256(),
            FutureTpmNvMutationClassificationV2.ConfirmedSuccess,
            SubmitAttempted: true,
            TbsResult: TpmV1.TBS_SUCCESS,
            TpmResponseCode: TpmV1.TPM_RC_SUCCESS,
            ResponseSha256: Response,
            DurableBeforeDecision: false);
        Require(FutureTpmNvRecoveryProtocolV2.Evaluate(
            intent,
            outcome,
            Ownership(intent, FutureTpmNvOwnershipStateV2.ExactRunOwned)) ==
            FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident);
    }

    private static void InterruptedReconciliationFreezes()
    {
        FutureTpmNvMutationIntentV2 intent = Intent();
        FutureTpmNvOwnershipProofV2 proof = Ownership(
            intent, FutureTpmNvOwnershipStateV2.ExactRunOwned) with
        {
            DurableReadBack = false,
        };
        Require(FutureTpmNvRecoveryProtocolV2.Evaluate(
            intent, UnknownAfterSubmit(intent), proof) ==
            FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident);
    }

    private static void LegacyV1ResidualCannotBeAdopted() =>
        Require(FutureTpmNvRecoveryProtocolV2.LegacyV1ResidualIncident() ==
            FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident);

    private static FutureTpmNvMutationIntentV2 Intent() => new(
        RunId,
        GrantId,
        Target,
        Marker,
        Surface,
        DurableBeforeSubmit: true);

    private static FutureTpmNvMutationOutcomeV2 UnknownAfterSubmit(
        FutureTpmNvMutationIntentV2 intent) => new(
            intent.IntentSha256(),
            FutureTpmNvMutationClassificationV2.OutcomeUnknown,
            SubmitAttempted: true,
            TbsResult: null,
            TpmResponseCode: null,
            ResponseSha256: null,
            DurableBeforeDecision: true);

    private static FutureTpmNvOwnershipProofV2 Ownership(
        FutureTpmNvMutationIntentV2 intent,
        FutureTpmNvOwnershipStateV2 state) => new(
            intent.IntentSha256(),
            state,
            state == FutureTpmNvOwnershipStateV2.ExactRunOwned
                ? intent.ExactTargetSha256
                : null,
            state == FutureTpmNvOwnershipStateV2.ExactRunOwned
                ? intent.RunOwnershipMarkerSha256
                : null,
            Evidence,
            DurableReadBack: true);

    private static FutureTpmNvRecoveryAuthorizationV2 Authorization(
        FutureTpmNvMutationIntentV2 intent,
        FutureTpmNvMutationOutcomeV2 outcome,
        FutureTpmNvOwnershipProofV2 ownership,
        string surface) => new(
            intent.IntentSha256(),
            outcome.OutcomeSha256(),
            ownership.ProofSha256(),
            surface,
            FutureTpmNvRecoveryOperationV2.UndefineExactRunOwnedIndex,
            CapabilityId,
            OneUseCapabilityIssued: true);

    private sealed class FakeRecoveryCapabilityStoreV2(
        bool forceOutcomeUnknown = false)
        : IFutureTpmNvRecoveryCapabilityStoreV2
    {
        private readonly Dictionary<string, string> consumed =
            new(StringComparer.Ordinal);

        internal int AttemptCount { get; private set; }

        public FutureTpmNvCapabilityConsumeResultV2 TryConsumeCreateNew(
            string capabilityId,
            string exactClaimSha256)
        {
            AttemptCount++;
            if (forceOutcomeUnknown)
            {
                return FutureTpmNvCapabilityConsumeResultV2.OutcomeUnknown;
            }
            return consumed.TryAdd(capabilityId, exactClaimSha256)
                ? FutureTpmNvCapabilityConsumeResultV2.CreatedDurably
                : FutureTpmNvCapabilityConsumeResultV2.AlreadyConsumed;
        }
    }

    private static void Require(bool condition)
    {
        if (!condition)
        {
            throw new InvalidOperationException(
                "Future TPM NV recovery protocol V2 selftest failed.");
        }
    }

    private static void RequireThrowsInvalidRequest(Action action)
    {
        try
        {
            action();
        }
        catch (OperatorException exception)
            when (exception.Reason == OperatorReason.InvalidRequest)
        {
            return;
        }
        throw new InvalidOperationException(
            "Future TPM NV recovery protocol V2 accepted a non-canonical outcome.");
    }
}
