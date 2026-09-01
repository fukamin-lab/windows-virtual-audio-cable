using System.Security.Cryptography;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal enum FutureTpmNvMutationClassificationV2
{
    ConfirmedSuccess,
    ExplicitRejected,
    OutcomeUnknown,
}

internal enum FutureTpmNvOwnershipStateV2
{
    Absent,
    ExactRunOwned,
    PresentWithoutRunOwnership,
    Unknown,
}

internal enum FutureTpmNvRecoveryOperationV2
{
    UndefineExactRunOwnedIndex,
}

internal enum FutureTpmNvCapabilityConsumeResultV2
{
    CreatedDurably,
    AlreadyConsumed,
    OutcomeUnknown,
}

internal interface IFutureTpmNvRecoveryCapabilityStoreV2
{
    FutureTpmNvCapabilityConsumeResultV2 TryConsumeCreateNew(
        string capabilityId,
        string exactClaimSha256);
}

internal enum FutureTpmNvRecoveryDecisionV2
{
    NoMutationRequired,
    StopExplicitRejection,
    StopOutcomeUnknown,
    FrozenResidualIncident,
    RecoveryApprovalRequired,
    ApprovedRecoverySurface,
}

internal sealed record FutureTpmNvMutationIntentV2(
    string RunId,
    string GrantId,
    string ExactTargetSha256,
    string RunOwnershipMarkerSha256,
    string ApprovedRecoverySurfaceSha256,
    bool DurableBeforeSubmit)
{
    internal const string Schema = "WVAC_TPM_NV_MUTATION_INTENT_V2";

    internal string IntentSha256()
    {
        Validate();
        return CanonicalSha256(new Dictionary<string, object?>
        {
            ["schema"] = Schema,
            ["runId"] = RunId,
            ["grantId"] = GrantId,
            ["exactTargetSha256"] = ExactTargetSha256,
            ["runOwnershipMarkerSha256"] = RunOwnershipMarkerSha256,
            ["approvedRecoverySurfaceSha256"] =
                ApprovedRecoverySurfaceSha256,
            ["durableBeforeSubmit"] = DurableBeforeSubmit,
        });
    }

    internal void Validate()
    {
        if (!ContractPatterns.IsRunId(RunId) ||
            !ContractPatterns.IsRunId(GrantId) ||
            !ContractPatterns.IsSha256(ExactTargetSha256) ||
            !ContractPatterns.IsSha256(RunOwnershipMarkerSha256) ||
            !ContractPatterns.IsSha256(ApprovedRecoverySurfaceSha256))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
    }

    private static string CanonicalSha256(Dictionary<string, object?> value)
    {
        byte[] canonical = StrictJson.Canonicalize(StrictJson.ToElement(value));
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }
}

internal sealed record FutureTpmNvMutationOutcomeV2(
    string IntentSha256,
    FutureTpmNvMutationClassificationV2 Classification,
    bool SubmitAttempted,
    uint? TbsResult,
    uint? TpmResponseCode,
    string? ResponseSha256,
    bool DurableBeforeDecision)
{
    internal const string Schema = "WVAC_TPM_NV_MUTATION_OUTCOME_V2";

    internal string OutcomeSha256()
    {
        Validate();
        byte[] canonical = StrictJson.Canonicalize(StrictJson.ToElement(
            new Dictionary<string, object?>
            {
                ["schema"] = Schema,
                ["intentSha256"] = IntentSha256,
                ["classification"] = Classification.ToString(),
                ["submitAttempted"] = SubmitAttempted,
                ["tbsResult"] = TbsResult,
                ["tpmResponseCode"] = TpmResponseCode,
                ["responseSha256"] = ResponseSha256,
                ["durableBeforeDecision"] = DurableBeforeDecision,
            }));
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    internal void Validate()
    {
        if (!ContractPatterns.IsSha256(IntentSha256) ||
            (ResponseSha256 is not null &&
             !ContractPatterns.IsSha256(ResponseSha256)))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
        bool exactKnownResult = SubmitAttempted && TbsResult == TpmV1.TBS_SUCCESS &&
            TpmResponseCode.HasValue && ResponseSha256 is not null;
        bool explicitPreSubmitRejection = !SubmitAttempted &&
            TbsResult is null && TpmResponseCode is null &&
            ResponseSha256 is null;
        bool valid = Classification switch
        {
            FutureTpmNvMutationClassificationV2.ConfirmedSuccess =>
                exactKnownResult && TpmResponseCode == TpmV1.TPM_RC_SUCCESS,
            FutureTpmNvMutationClassificationV2.ExplicitRejected =>
                explicitPreSubmitRejection ||
                (exactKnownResult && TpmResponseCode != TpmV1.TPM_RC_SUCCESS),
            FutureTpmNvMutationClassificationV2.OutcomeUnknown =>
                SubmitAttempted && !exactKnownResult,
            _ => false,
        };
        if (!valid)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
    }
}

internal sealed record FutureTpmNvOwnershipProofV2(
    string IntentSha256,
    FutureTpmNvOwnershipStateV2 State,
    string? ExactTargetSha256,
    string? RunOwnershipMarkerSha256,
    string EvidenceSha256,
    bool DurableReadBack)
{
    internal const string Schema = "WVAC_TPM_NV_RUN_OWNERSHIP_PROOF_V2";

    internal string ProofSha256()
    {
        Validate();
        byte[] canonical = StrictJson.Canonicalize(StrictJson.ToElement(
            new Dictionary<string, object?>
            {
                ["schema"] = Schema,
                ["intentSha256"] = IntentSha256,
                ["state"] = State.ToString(),
                ["exactTargetSha256"] = ExactTargetSha256,
                ["runOwnershipMarkerSha256"] = RunOwnershipMarkerSha256,
                ["evidenceSha256"] = EvidenceSha256,
                ["durableReadBack"] = DurableReadBack,
            }));
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    internal void Validate()
    {
        if (!ContractPatterns.IsSha256(IntentSha256) ||
            !ContractPatterns.IsSha256(EvidenceSha256) ||
            (ExactTargetSha256 is not null &&
             !ContractPatterns.IsSha256(ExactTargetSha256)) ||
            (RunOwnershipMarkerSha256 is not null &&
             !ContractPatterns.IsSha256(RunOwnershipMarkerSha256)) ||
            (State == FutureTpmNvOwnershipStateV2.ExactRunOwned &&
             (ExactTargetSha256 is null || RunOwnershipMarkerSha256 is null)))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
    }
}

internal sealed record FutureTpmNvRecoveryAuthorizationV2(
    string IntentSha256,
    string OutcomeSha256,
    string OwnershipProofSha256,
    string RecoverySurfaceSha256,
    FutureTpmNvRecoveryOperationV2 Operation,
    string CapabilityId,
    bool OneUseCapabilityIssued)
{
    internal string ClaimSha256()
    {
        Validate();
        byte[] canonical = StrictJson.Canonicalize(StrictJson.ToElement(
            new Dictionary<string, object?>
            {
                ["intentSha256"] = IntentSha256,
                ["outcomeSha256"] = OutcomeSha256,
                ["ownershipProofSha256"] = OwnershipProofSha256,
                ["recoverySurfaceSha256"] = RecoverySurfaceSha256,
                ["operation"] = Operation.ToString(),
                ["capabilityId"] = CapabilityId,
            }));
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    internal void Validate()
    {
        if (!ContractPatterns.IsSha256(IntentSha256) ||
            !ContractPatterns.IsSha256(OutcomeSha256) ||
            !ContractPatterns.IsSha256(OwnershipProofSha256) ||
            !ContractPatterns.IsSha256(RecoverySurfaceSha256) ||
            !ContractPatterns.IsRunId(CapabilityId) ||
            !OneUseCapabilityIssued ||
            Operation !=
                FutureTpmNvRecoveryOperationV2.UndefineExactRunOwnedIndex)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
    }
}

internal static class FutureTpmNvRecoveryProtocolV2
{
    internal static FutureTpmNvRecoveryDecisionV2 LegacyV1ResidualIncident() =>
        FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident;

    internal static FutureTpmNvRecoveryDecisionV2 Evaluate(
        FutureTpmNvMutationIntentV2 intent,
        FutureTpmNvMutationOutcomeV2 outcome,
        FutureTpmNvOwnershipProofV2 ownership,
        FutureTpmNvRecoveryAuthorizationV2? authorization = null,
        IFutureTpmNvRecoveryCapabilityStoreV2? capabilityStore = null)
    {
        ArgumentNullException.ThrowIfNull(intent);
        ArgumentNullException.ThrowIfNull(outcome);
        ArgumentNullException.ThrowIfNull(ownership);
        intent.Validate();
        outcome.Validate();
        ownership.Validate();
        string intentSha256 = intent.IntentSha256();
        if (!intent.DurableBeforeSubmit || !outcome.DurableBeforeDecision ||
            !ownership.DurableReadBack ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                outcome.IntentSha256, intentSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                ownership.IntentSha256, intentSha256))
        {
            return FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident;
        }

        if (ownership.State == FutureTpmNvOwnershipStateV2.Absent)
        {
            return outcome.Classification switch
            {
                FutureTpmNvMutationClassificationV2.ExplicitRejected =>
                    FutureTpmNvRecoveryDecisionV2.StopExplicitRejection,
                FutureTpmNvMutationClassificationV2.OutcomeUnknown =>
                    FutureTpmNvRecoveryDecisionV2.StopOutcomeUnknown,
                _ => FutureTpmNvRecoveryDecisionV2.NoMutationRequired,
            };
        }
        if (ownership.State != FutureTpmNvOwnershipStateV2.ExactRunOwned ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                ownership.ExactTargetSha256!, intent.ExactTargetSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                ownership.RunOwnershipMarkerSha256!,
                intent.RunOwnershipMarkerSha256))
        {
            return FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident;
        }
        if (outcome.Classification ==
            FutureTpmNvMutationClassificationV2.ExplicitRejected)
        {
            return FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident;
        }
        if (authorization is null)
        {
            return FutureTpmNvRecoveryDecisionV2.RecoveryApprovalRequired;
        }

        try
        {
            authorization.Validate();
        }
        catch (OperatorException)
        {
            return FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident;
        }
        bool exactAuthorization = OwnerApprovalTrustRootV1.FixedEquals(
                authorization.IntentSha256, intentSha256) &&
            OwnerApprovalTrustRootV1.FixedEquals(
                authorization.OutcomeSha256, outcome.OutcomeSha256()) &&
            OwnerApprovalTrustRootV1.FixedEquals(
                authorization.OwnershipProofSha256,
                ownership.ProofSha256()) &&
            OwnerApprovalTrustRootV1.FixedEquals(
                authorization.RecoverySurfaceSha256,
                intent.ApprovedRecoverySurfaceSha256);
        if (!exactAuthorization || capabilityStore is null)
        {
            return FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident;
        }
        return capabilityStore.TryConsumeCreateNew(
                authorization.CapabilityId,
                authorization.ClaimSha256()) ==
            FutureTpmNvCapabilityConsumeResultV2.CreatedDurably
            ? FutureTpmNvRecoveryDecisionV2.ApprovedRecoverySurface
            : FutureTpmNvRecoveryDecisionV2.FrozenResidualIncident;
    }
}
