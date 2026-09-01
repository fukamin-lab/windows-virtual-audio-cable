namespace Wvac.ProofOperator;

internal enum OwnerApprovalSecurityProfileKindV2
{
    Unavailable,
    ManagedLocal,
    RawTpmNvResearch,
}

internal enum OwnerApprovalRollbackResistanceV2
{
    None,
    ProtectedLocalStateOnly,
    HardwareMonotonicResearchOnly,
}

internal sealed record OwnerApprovalSecurityProfileV2(
    OwnerApprovalSecurityProfileKindV2 Kind,
    bool RequiresSignedV4Grant,
    bool RequiresNonExportablePlatformP256Key,
    bool RequiresDurableCreateNewClaim,
    bool RequiresProtectedJournal,
    OwnerApprovalRollbackResistanceV2 RollbackResistance,
    bool ClaimsFullVolumeOrImageRollbackResistance,
    bool ProductionEnabled)
{
    internal void Validate()
    {
        bool baselineComplete = RequiresSignedV4Grant &&
            RequiresNonExportablePlatformP256Key &&
            RequiresDurableCreateNewClaim &&
            RequiresProtectedJournal;
        bool valid = Kind switch
        {
            OwnerApprovalSecurityProfileKindV2.Unavailable =>
                !baselineComplete &&
                RollbackResistance == OwnerApprovalRollbackResistanceV2.None &&
                !ClaimsFullVolumeOrImageRollbackResistance &&
                !ProductionEnabled,
            OwnerApprovalSecurityProfileKindV2.ManagedLocal =>
                baselineComplete &&
                RollbackResistance ==
                    OwnerApprovalRollbackResistanceV2.ProtectedLocalStateOnly &&
                !ClaimsFullVolumeOrImageRollbackResistance &&
                !ProductionEnabled,
            OwnerApprovalSecurityProfileKindV2.RawTpmNvResearch =>
                baselineComplete &&
                RollbackResistance ==
                    OwnerApprovalRollbackResistanceV2
                        .HardwareMonotonicResearchOnly &&
                !ClaimsFullVolumeOrImageRollbackResistance &&
                !ProductionEnabled,
            _ => false,
        };
        if (!valid)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
    }
}

internal static class OwnerApprovalSecurityProfilesV2
{
    internal static readonly OwnerApprovalSecurityProfileV2 Unavailable = new(
        OwnerApprovalSecurityProfileKindV2.Unavailable,
        RequiresSignedV4Grant: false,
        RequiresNonExportablePlatformP256Key: false,
        RequiresDurableCreateNewClaim: false,
        RequiresProtectedJournal: false,
        OwnerApprovalRollbackResistanceV2.None,
        ClaimsFullVolumeOrImageRollbackResistance: false,
        ProductionEnabled: false);

    internal static readonly OwnerApprovalSecurityProfileV2 ManagedLocalCandidate =
        new(
            OwnerApprovalSecurityProfileKindV2.ManagedLocal,
            RequiresSignedV4Grant: true,
            RequiresNonExportablePlatformP256Key: true,
            RequiresDurableCreateNewClaim: true,
            RequiresProtectedJournal: true,
            OwnerApprovalRollbackResistanceV2.ProtectedLocalStateOnly,
            ClaimsFullVolumeOrImageRollbackResistance: false,
            ProductionEnabled: false);

    internal static readonly OwnerApprovalSecurityProfileV2 RawTpmNvResearchCandidate =
        new(
            OwnerApprovalSecurityProfileKindV2.RawTpmNvResearch,
            RequiresSignedV4Grant: true,
            RequiresNonExportablePlatformP256Key: true,
            RequiresDurableCreateNewClaim: true,
            RequiresProtectedJournal: true,
            OwnerApprovalRollbackResistanceV2.HardwareMonotonicResearchOnly,
            ClaimsFullVolumeOrImageRollbackResistance: false,
            ProductionEnabled: false);

    internal static void RequireProductionUnavailable()
    {
        Unavailable.Validate();
        ManagedLocalCandidate.Validate();
        RawTpmNvResearchCandidate.Validate();
        if (Unavailable.ProductionEnabled ||
            ManagedLocalCandidate.ProductionEnabled ||
            RawTpmNvResearchCandidate.ProductionEnabled)
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
    }
}
