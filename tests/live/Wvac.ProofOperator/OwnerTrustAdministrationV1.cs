using System.Security.Cryptography;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal enum OwnerTrustOperationV1
{
    InitialProvisioning,
    DestroyAndReprovision,
}

internal enum OwnerTrustTransitionStageV1
{
    None,
    Prepared,
    Retiring,
    OldTrustRetired,
    OldKeyDestroyed,
    NewKeyCreated,
    NewTrustWritten,
    Complete,
}

internal sealed record OwnerTrustEnvironmentSnapshotV1(
    bool InspectionComplete,
    bool Administrator,
    bool StorageSafe,
    bool Tpm20Present,
    bool PlatformCryptoProviderPresent,
    bool PlatformCryptoProviderP256Supported,
    bool RetirementAnchorReadSucceeded,
    bool RetirementAnchorSupported,
    bool TrustRootStateKnown,
    bool TrustRootPresent,
    bool TrustRootValid,
    bool KeyStateKnown,
    bool KeyPresent,
    bool KeyMatchesTrust,
    bool ActiveLeasePresent,
    bool ConsumedClaimPresent,
    bool ProductionRunRootPresent,
    bool AmbiguousResidue);

internal sealed record OwnerTrustPlanStepV1(
    int Order,
    string Action,
    string Target,
    bool MutatesSystem,
    string FailureEffect);

internal sealed record OwnerTrustPreparationResultV1(
    OwnerTrustOperationV1 Operation,
    bool Ready,
    string Reason,
    string StateSha256,
    string PlanSha256,
    IReadOnlyList<OwnerTrustPlanStepV1> Steps,
    bool MutatesSystem);

internal static class ProductionOwnerTrustPreparationV1
{
    internal static OwnerTrustPreparationResultV1 Prepare(
        OwnerTrustOperationV1 operation,
        OwnerTrustEnvironmentSnapshotV1 snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        IReadOnlyList<OwnerTrustPlanStepV1> steps = BuildPlan(operation);
        string stateSha256 = HashState(snapshot);
        string planSha256 = HashPlan(operation, steps);
        string reason = ReadinessReason(operation, snapshot);
        return new OwnerTrustPreparationResultV1(
            operation,
            string.Equals(reason, "ready", StringComparison.Ordinal),
            reason,
            stateSha256,
            planSha256,
            steps,
            MutatesSystem: false);
    }

    private static string ReadinessReason(
        OwnerTrustOperationV1 operation,
        OwnerTrustEnvironmentSnapshotV1 snapshot)
    {
        if (!snapshot.InspectionComplete || !snapshot.TrustRootStateKnown ||
            !snapshot.KeyStateKnown)
        {
            return "state_unknown";
        }
        if (!snapshot.Administrator)
        {
            return "elevation_required_for_future_execute";
        }
        if (!snapshot.StorageSafe)
        {
            return "unsafe_storage";
        }
        if (snapshot.ActiveLeasePresent)
        {
            return "active_approval_lease";
        }
        if (snapshot.ConsumedClaimPresent)
        {
            return "consumed_claim_present";
        }
        if (snapshot.ProductionRunRootPresent)
        {
            return "production_run_root_present";
        }
        if (snapshot.AmbiguousResidue)
        {
            return "ambiguous_residue";
        }
        if (!snapshot.Tpm20Present)
        {
            return "tpm20_unavailable";
        }
        if (!snapshot.PlatformCryptoProviderPresent)
        {
            return "platform_crypto_provider_unavailable";
        }
        if (!snapshot.PlatformCryptoProviderP256Supported)
        {
            return "platform_crypto_provider_p256_unavailable";
        }
        if (!snapshot.RetirementAnchorReadSucceeded ||
            !snapshot.RetirementAnchorSupported)
        {
            return "tpm_monotonic_retirement_anchor_not_proven";
        }

        return operation switch
        {
            OwnerTrustOperationV1.InitialProvisioning
                when snapshot.TrustRootPresent => "trust_root_already_present",
            OwnerTrustOperationV1.InitialProvisioning
                when snapshot.KeyPresent => "owner_key_already_present",
            OwnerTrustOperationV1.DestroyAndReprovision
                when !snapshot.TrustRootPresent => "trust_root_absent",
            OwnerTrustOperationV1.DestroyAndReprovision
                when !snapshot.TrustRootValid => "trust_root_invalid",
            OwnerTrustOperationV1.DestroyAndReprovision
                when snapshot.KeyPresent && !snapshot.KeyMatchesTrust =>
                    "key_trust_mismatch",
            _ => "ready",
        };
    }

    private static IReadOnlyList<OwnerTrustPlanStepV1> BuildPlan(
        OwnerTrustOperationV1 operation)
    {
        List<OwnerTrustPlanStepV1> steps =
        [
            new(1, "recheck-exact-state", "fixed trust/key/run/claim paths",
                false, "stop_without_change"),
            new(2, "acquire-exclusive-trust-lease", "trust-root.json",
                false, "stop_without_change"),
            new(3, "record-prepared-transition", "protected transition ledger",
                true, "safe_exact_resume_before_anchor_advance"),
            new(4, "advance-retirement-epoch", "TPM NV monotonic anchor",
                true, "hard_outage_until_exact_resume"),
            new(5, "record-retiring-transition", "protected transition ledger",
                true, "old_root_not_admitted"),
        ];
        if (operation == OwnerTrustOperationV1.DestroyAndReprovision)
        {
            steps.Add(new(6, "revoke-and-retire-current-trust", "trust-root.json",
                true, "old_root_permanently_rejected"));
            steps.Add(new(7, "delete-current-key-if-present",
                OwnerTrustKeyPolicyV1.SymbolicKeyTarget,
                true, "old_key_absent_or_transition_blocked"));
        }

        int next = steps.Count + 1;
        steps.Add(new(next++, "create-current-user-platform-p256-key",
            OwnerTrustKeyPolicyV1.SymbolicKeyTarget,
            true, "transition_blocked_with_exact_orphan_key"));
        steps.Add(new(next++, "write-owner-system-trust-document",
            "%LOCALAPPDATA%\\WvacTest\\owner-approval-v1\\trust-root.json",
            true, "transition_blocked_until_exact_readback"));
        steps.Add(new(next++, "verify-anchor-key-trust-binding", "private readback",
            false, "transition_blocked"));
        steps.Add(new(next, "record-complete-transition", "protected transition ledger",
            true, "admission_enabled_only_after_readback"));
        return steps;
    }

    private static string HashState(OwnerTrustEnvironmentSnapshotV1 value) =>
        CanonicalSha256(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_OWNER_TRUST_ENVIRONMENT_SNAPSHOT_V1",
            ["inspectionComplete"] = value.InspectionComplete,
            ["administrator"] = value.Administrator,
            ["storageSafe"] = value.StorageSafe,
            ["tpm20Present"] = value.Tpm20Present,
            ["platformCryptoProviderPresent"] = value.PlatformCryptoProviderPresent,
            ["platformCryptoProviderP256Supported"] =
                value.PlatformCryptoProviderP256Supported,
            ["retirementAnchorReadSucceeded"] = value.RetirementAnchorReadSucceeded,
            ["retirementAnchorSupported"] = value.RetirementAnchorSupported,
            ["trustRootStateKnown"] = value.TrustRootStateKnown,
            ["trustRootPresent"] = value.TrustRootPresent,
            ["trustRootValid"] = value.TrustRootValid,
            ["keyStateKnown"] = value.KeyStateKnown,
            ["keyPresent"] = value.KeyPresent,
            ["keyMatchesTrust"] = value.KeyMatchesTrust,
            ["activeLeasePresent"] = value.ActiveLeasePresent,
            ["consumedClaimPresent"] = value.ConsumedClaimPresent,
            ["productionRunRootPresent"] = value.ProductionRunRootPresent,
            ["ambiguousResidue"] = value.AmbiguousResidue,
        });

    private static string HashPlan(
        OwnerTrustOperationV1 operation,
        IReadOnlyList<OwnerTrustPlanStepV1> steps) =>
        CanonicalSha256(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_OWNER_TRUST_MUTATION_PLAN_V1",
            ["operation"] = OperationName(operation),
            ["keyProvider"] = OwnerTrustKeyPolicyV1.ProviderName,
            ["keyAlgorithm"] = OwnerTrustKeyPolicyV1.AlgorithmName,
            ["keyName"] = OwnerTrustKeyPolicyV1.KeyName,
            ["keyScope"] = "CurrentUser",
            ["keyExportPolicy"] = "none",
            ["keyUsage"] = "signing-only",
            ["machineKey"] = false,
            ["steps"] = steps.Select(step => new Dictionary<string, object?>
            {
                ["order"] = step.Order,
                ["action"] = step.Action,
                ["target"] = step.Target,
                ["mutatesSystem"] = step.MutatesSystem,
                ["failureEffect"] = step.FailureEffect,
            }).ToArray(),
        });

    private static string CanonicalSha256(Dictionary<string, object?> value)
    {
        byte[] bytes = StrictJson.Canonicalize(StrictJson.ToElement(value));
        try
        {
            return StrictJson.Sha256Hex(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    internal static string OperationName(OwnerTrustOperationV1 operation) =>
        operation switch
        {
            OwnerTrustOperationV1.InitialProvisioning => "initial-provisioning",
            OwnerTrustOperationV1.DestroyAndReprovision => "destroy-and-reprovision",
            _ => throw new OperatorException(OperatorReason.InvalidRequest),
        };
}

internal static class OwnerTrustKeyPolicyV1
{
    internal const string ProviderName = "Microsoft Platform Crypto Provider";
    internal const string AlgorithmName = "ECDSA_P256";
    internal const string KeyName = "WVAC Owner Approval V1";
    internal const string SymbolicKeyTarget =
        "CurrentUser/Microsoft Platform Crypto Provider/WVAC Owner Approval V1";

    internal static CngKeyCreationParameters CreateCreationParameters() => new()
    {
        Provider = new CngProvider(ProviderName),
        ExportPolicy = CngExportPolicies.None,
        KeyUsage = CngKeyUsages.Signing,
        KeyCreationOptions = CngKeyCreationOptions.None,
    };

    internal static void Require(OwnerTrustSigningKeyMetadataV1 metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        if (!string.Equals(metadata.ProviderName, ProviderName, StringComparison.Ordinal) ||
            !string.Equals(metadata.AlgorithmName, CngAlgorithm.ECDsaP256.Algorithm,
                StringComparison.Ordinal) ||
            metadata.KeySize != 256 || metadata.ExportPolicy != CngExportPolicies.None ||
            metadata.KeyUsage != CngKeyUsages.Signing || metadata.IsMachineKey)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }
}

internal sealed record OwnerTrustSigningKeyMetadataV1(
    string ProviderName,
    string AlgorithmName,
    int KeySize,
    CngExportPolicies ExportPolicy,
    CngKeyUsages KeyUsage,
    bool IsMachineKey);

internal sealed class OwnerTrustSigningKeyLeaseV1 : IDisposable
{
    private readonly CngKey? _cngKey;
    private int _disposed;

    internal OwnerTrustSigningKeyLeaseV1(
        ECDsa key,
        OwnerTrustSigningKeyMetadataV1 metadata,
        CngKey? cngKey = null)
    {
        Key = key ?? throw new ArgumentNullException(nameof(key));
        Metadata = metadata ?? throw new ArgumentNullException(nameof(metadata));
        _cngKey = cngKey;
    }

    internal ECDsa Key { get; }

    internal OwnerTrustSigningKeyMetadataV1 Metadata { get; }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            Key.Dispose();
            _cngKey?.Dispose();
        }
    }
}

internal interface IOwnerTrustSigningKeyProviderV1
{
    OwnerTrustSigningKeyLeaseV1 Open();
}

internal sealed class ProductionOwnerTrustSigningKeyProviderV1 :
    IOwnerTrustSigningKeyProviderV1
{
    public OwnerTrustSigningKeyLeaseV1 Open()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }

        CngKey? cngKey = null;
        ECDsaCng? signingKey = null;
        try
        {
            CngKey openedKey = CngKey.Open(
                OwnerTrustKeyPolicyV1.KeyName,
                new CngProvider(OwnerTrustKeyPolicyV1.ProviderName),
                CngKeyOpenOptions.UserKey);
            cngKey = openedKey;
            signingKey = new ECDsaCng(openedKey);
            var metadata = new OwnerTrustSigningKeyMetadataV1(
                openedKey.Provider?.Provider ?? string.Empty,
                openedKey.Algorithm.Algorithm,
                signingKey.KeySize,
                openedKey.ExportPolicy,
                openedKey.KeyUsage,
                openedKey.IsMachineKey);
            OwnerTrustKeyPolicyV1.Require(metadata);
            OwnerTrustSigningKeyLeaseV1 lease = new(signingKey, metadata, cngKey);
            signingKey = null;
            cngKey = null;
            return lease;
        }
        catch (OperatorException)
        {
            throw;
        }
        catch (CryptographicException)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        finally
        {
            signingKey?.Dispose();
            cngKey?.Dispose();
        }
    }
}

internal sealed class OwnerTrustSigningServiceV1
{
    private readonly IOwnerTrustSigningKeyProviderV1 _keyProvider;

    internal OwnerTrustSigningServiceV1(IOwnerTrustSigningKeyProviderV1 keyProvider)
    {
        _keyProvider = keyProvider ?? throw new ArgumentNullException(nameof(keyProvider));
    }

    internal byte[] Issue(
        DetachedOwnerGrantIssuanceV4 issuance,
        OwnerApprovalSigningRequestV4 signingRequest,
        OwnerApprovalTrustRootV1 trustRoot,
        DateTimeOffset signingTimeUtc)
    {
        using OwnerTrustSigningKeyLeaseV1 lease = _keyProvider.Open();
        OwnerTrustKeyPolicyV1.Require(lease.Metadata);
        byte[] publicKey = lease.Key.ExportSubjectPublicKeyInfo();
        try
        {
            if (!OwnerApprovalTrustRootV1.FixedEquals(
                    StrictJson.Sha256Hex(publicKey),
                    trustRoot.VerificationKeyIdSha256))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            return DetachedOwnerGrantIssuerV4.Issue(
                issuance,
                signingRequest,
                trustRoot,
                lease.Key,
                signingTimeUtc);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicKey);
        }
    }
}

internal sealed record OwnerTrustExecutionRequestV1(
    OwnerTrustOperationV1 Operation,
    string TransitionId,
    string NewTrustRootId,
    string? ExpectedCurrentTrustRootId,
    string? ExpectedCurrentTrustDocumentSha256,
    long ExpectedRetirementEpoch,
    DateTimeOffset ValidFromUtc,
    DateTimeOffset ValidUntilUtc,
    string ExpectedStateSha256,
    string ApprovedPlanSha256)
{
    internal string RequestSha256()
    {
        byte[] bytes = StrictJson.Canonicalize(StrictJson.ToElement(
            new Dictionary<string, object?>
            {
                ["schema"] = "WVAC_OWNER_TRUST_EXECUTION_REQUEST_V1",
                ["operation"] = ProductionOwnerTrustPreparationV1.OperationName(Operation),
                ["transitionId"] = TransitionId,
                ["newTrustRootId"] = NewTrustRootId,
                ["expectedCurrentTrustRootId"] = ExpectedCurrentTrustRootId,
                ["expectedCurrentTrustDocumentSha256"] =
                    ExpectedCurrentTrustDocumentSha256,
                ["expectedRetirementEpoch"] = ExpectedRetirementEpoch,
                ["validFromUtc"] = OwnerApprovalTime.FormatUtc(ValidFromUtc),
                ["validUntilUtc"] = OwnerApprovalTime.FormatUtc(ValidUntilUtc),
                ["expectedStateSha256"] = ExpectedStateSha256,
                ["approvedPlanSha256"] = ApprovedPlanSha256,
            }));
        try
        {
            return StrictJson.Sha256Hex(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}

internal sealed record OwnerTrustDurableKeyV1(
    string VerificationKeyIdSha256,
    byte[] SubjectPublicKeyInfo);

internal sealed record OwnerTrustDurableTrustV1(
    string TrustRootId,
    string VerificationKeyIdSha256,
    string TrustDocumentSha256,
    string ProvisioningRequestSha256,
    long RetirementEpoch,
    bool Active);

internal sealed record OwnerTrustMutationSnapshotV1(
    OwnerTrustEnvironmentSnapshotV1 Environment,
    long RetirementEpoch,
    long LastCompletedEpoch,
    string? LastCompletedRequestSha256,
    string? PendingRequestSha256,
    OwnerTrustTransitionStageV1 Stage,
    OwnerTrustDurableTrustV1? Trust,
    OwnerTrustDurableKeyV1? Key,
    IReadOnlyList<string> RetiredTrustRootIds);

internal interface IOwnerTrustAdmissionLeaseV1 : IDisposable
{
    OwnerTrustMutationSnapshotV1 Snapshot { get; }
}

internal interface IOwnerTrustAdmissionSourceV1
{
    // Production implementations must acquire the shared side of the same
    // cross-process coordination primitive used by the mutation port's
    // exclusive lease, then capture Snapshot while that shared lease is held.
    IOwnerTrustAdmissionLeaseV1 AcquireSharedAdmissionLeaseAndRead();
}

internal sealed class UnavailableOwnerTrustAdmissionSourceV1 :
    IOwnerTrustAdmissionSourceV1
{
    internal static readonly UnavailableOwnerTrustAdmissionSourceV1 Instance = new();

    private UnavailableOwnerTrustAdmissionSourceV1()
    {
    }

    public IOwnerTrustAdmissionLeaseV1 AcquireSharedAdmissionLeaseAndRead() =>
        throw new OperatorException(OperatorReason.StateUnavailable);
}

internal interface IOwnerTrustRetirementAnchorV1
{
    long AdvanceRetirementEpoch(long expectedEpoch, string requestSha256);
}

internal interface IOwnerTrustMutationLeaseV1 : IDisposable;

internal interface IOwnerTrustMutationPortV1 :
    IOwnerTrustRetirementAnchorV1,
    IOwnerTrustAdmissionSourceV1
{
    OwnerTrustMutationSnapshotV1 Inspect();

    IOwnerTrustMutationLeaseV1 AcquireExclusiveTrustLeaseAndRecheck(
        OwnerTrustExecutionRequestV1 request);

    void RecordPreparedTransition(
        OwnerTrustExecutionRequestV1 request,
        string requestSha256,
        long expectedRetirementEpoch);

    void RecordRetiringTransition(
        OwnerTrustExecutionRequestV1 request,
        string requestSha256,
        long retirementEpoch);

    void RetireCurrentTrust(
        OwnerTrustExecutionRequestV1 request,
        long retirementEpoch);

    void DestroyCurrentKeyIfPresent(OwnerTrustExecutionRequestV1 request);

    OwnerTrustDurableKeyV1 CreateNonExportableP256Key(
        OwnerTrustExecutionRequestV1 request,
        CngKeyCreationParameters exactPolicy);

    void WriteNewTrust(
        OwnerTrustExecutionRequestV1 request,
        OwnerTrustDurableKeyV1 key,
        byte[] canonicalTrustDocument,
        long retirementEpoch);

    void CompleteTransition(OwnerTrustExecutionRequestV1 request, long retirementEpoch);
}

internal static class OwnerTrustProvisioningCoordinatorV1
{
    internal static OwnerTrustMutationSnapshotV1 Execute(
        OwnerTrustExecutionRequestV1 request,
        IOwnerTrustMutationPortV1 port)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(port);
        ValidateRequest(request);
        string requestSha256 = request.RequestSha256();
        OwnerTrustMutationSnapshotV1 before = port.Inspect();
        if (IsCompletedExactRequest(before, request, requestSha256))
        {
            return before;
        }
        if (before.PendingRequestSha256 is null)
        {
            OwnerTrustPreparationResultV1 preparation =
                ProductionOwnerTrustPreparationV1.Prepare(
                    request.Operation,
                    before.Environment);
            if (!preparation.Ready ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    preparation.StateSha256, request.ExpectedStateSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    preparation.PlanSha256, request.ApprovedPlanSha256) ||
                before.RetirementEpoch != request.ExpectedRetirementEpoch)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
        }
        else if (!OwnerApprovalTrustRootV1.FixedEquals(
                     before.PendingRequestSha256,
                     requestSha256))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }

        using IOwnerTrustMutationLeaseV1 mutationLease =
            port.AcquireExclusiveTrustLeaseAndRecheck(request);
        OwnerTrustMutationSnapshotV1 postLease = port.Inspect();
        if (IsCompletedExactRequest(postLease, request, requestSha256))
        {
            return postLease;
        }
        ValidatePostLeaseSnapshot(request, requestSha256, postLease);
        port.RecordPreparedTransition(
            request,
            requestSha256,
            request.ExpectedRetirementEpoch);
        long retirementEpoch = port.AdvanceRetirementEpoch(
            request.ExpectedRetirementEpoch,
            requestSha256);
        port.RecordRetiringTransition(request, requestSha256, retirementEpoch);
        if (request.Operation == OwnerTrustOperationV1.DestroyAndReprovision)
        {
            port.RetireCurrentTrust(request, retirementEpoch);
            port.DestroyCurrentKeyIfPresent(request);
        }

        OwnerTrustDurableKeyV1 key = port.CreateNonExportableP256Key(
            request,
            OwnerTrustKeyPolicyV1.CreateCreationParameters());
        byte[] trustDocument = OwnerTrustDocumentFactoryV1.CreateActive(
            request.NewTrustRootId,
            key.SubjectPublicKeyInfo,
            request.ValidFromUtc,
            request.ValidUntilUtc);
        try
        {
            port.WriteNewTrust(request, key, trustDocument, retirementEpoch);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(trustDocument);
        }
        port.CompleteTransition(request, retirementEpoch);

        OwnerTrustMutationSnapshotV1 after = port.Inspect();
        if (!IsCompletedExactRequest(after, request, requestSha256) ||
            !IsExpectedNewTrust(
                request,
                after,
                checked(request.ExpectedRetirementEpoch + 1)))
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
        return after;
    }

    private static bool IsCompletedExactRequest(
        OwnerTrustMutationSnapshotV1 snapshot,
        OwnerTrustExecutionRequestV1 request,
        string requestSha256) =>
        snapshot.PendingRequestSha256 is null &&
        snapshot.LastCompletedRequestSha256 is not null &&
        OwnerApprovalTrustRootV1.FixedEquals(
            snapshot.LastCompletedRequestSha256,
            requestSha256) &&
        OwnerTrustAdmissionV1.IsAdmitted(snapshot) &&
        snapshot.Trust is not null &&
        OwnerApprovalTrustRootV1.FixedEquals(
            snapshot.Trust.TrustRootId,
            request.NewTrustRootId);

    private static void ValidatePostLeaseSnapshot(
        OwnerTrustExecutionRequestV1 request,
        string requestSha256,
        OwnerTrustMutationSnapshotV1 snapshot)
    {
        OwnerTrustEnvironmentSnapshotV1 environment = snapshot.Environment;
        if (!environment.InspectionComplete || !environment.Administrator ||
            !environment.StorageSafe || !environment.Tpm20Present ||
            !environment.PlatformCryptoProviderPresent ||
            !environment.PlatformCryptoProviderP256Supported ||
            !environment.RetirementAnchorReadSucceeded ||
            !environment.RetirementAnchorSupported ||
            !environment.TrustRootStateKnown || !environment.KeyStateKnown ||
            environment.ActiveLeasePresent || environment.ConsumedClaimPresent ||
            environment.ProductionRunRootPresent || environment.AmbiguousResidue ||
            environment.TrustRootPresent != (snapshot.Trust is not null) ||
            environment.KeyPresent != (snapshot.Key is not null) ||
            environment.TrustRootValid != (snapshot.Trust is not null) ||
            snapshot.RetiredTrustRootIds.Contains(
                request.NewTrustRootId,
                StringComparer.Ordinal) ||
            (snapshot.Key is not null &&
             !OwnerTrustAdmissionV1.HasValidP256Material(snapshot.Key)))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }

        bool actualKeyMatchesTrust = snapshot.Trust is not null &&
            snapshot.Key is not null &&
            OwnerApprovalTrustRootV1.FixedEquals(
                snapshot.Trust.VerificationKeyIdSha256,
                snapshot.Key.VerificationKeyIdSha256);
        if (environment.KeyMatchesTrust != actualKeyMatchesTrust)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }

        if (snapshot.PendingRequestSha256 is null)
        {
            ValidateNewTransitionSnapshot(request, snapshot);
            return;
        }
        if (!OwnerApprovalTrustRootV1.FixedEquals(
                snapshot.PendingRequestSha256,
                requestSha256))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        ValidateResumeSnapshot(request, snapshot);
    }

    private static void ValidateNewTransitionSnapshot(
        OwnerTrustExecutionRequestV1 request,
        OwnerTrustMutationSnapshotV1 snapshot)
    {
        OwnerTrustPreparationResultV1 preparation =
            ProductionOwnerTrustPreparationV1.Prepare(
                request.Operation,
                snapshot.Environment);
        if (!preparation.Ready ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                preparation.StateSha256, request.ExpectedStateSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                preparation.PlanSha256, request.ApprovedPlanSha256) ||
            snapshot.RetirementEpoch != request.ExpectedRetirementEpoch ||
            snapshot.LastCompletedEpoch != request.ExpectedRetirementEpoch)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }

        if (request.Operation == OwnerTrustOperationV1.InitialProvisioning)
        {
            if (snapshot.Stage != OwnerTrustTransitionStageV1.None ||
                snapshot.Trust is not null || snapshot.Key is not null)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            return;
        }

        if (snapshot.Stage != OwnerTrustTransitionStageV1.Complete ||
            !IsExpectedCurrentTrust(request, snapshot.Trust, active: true) ||
            snapshot.Trust!.RetirementEpoch != request.ExpectedRetirementEpoch ||
            snapshot.RetiredTrustRootIds.Contains(
                snapshot.Trust.TrustRootId,
                StringComparer.Ordinal))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    private static void ValidateResumeSnapshot(
        OwnerTrustExecutionRequestV1 request,
        OwnerTrustMutationSnapshotV1 snapshot)
    {
        long advancedEpoch = checked(request.ExpectedRetirementEpoch + 1);
        if (snapshot.Stage < OwnerTrustTransitionStageV1.Prepared ||
            snapshot.Stage >= OwnerTrustTransitionStageV1.Complete ||
            snapshot.LastCompletedEpoch != request.ExpectedRetirementEpoch ||
            (snapshot.RetirementEpoch == request.ExpectedRetirementEpoch &&
             snapshot.Stage != OwnerTrustTransitionStageV1.Prepared) ||
            (snapshot.RetirementEpoch != request.ExpectedRetirementEpoch &&
             snapshot.RetirementEpoch != advancedEpoch))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }

        if (request.Operation == OwnerTrustOperationV1.InitialProvisioning)
        {
            ValidateInitialResumeSnapshot(request, snapshot, advancedEpoch);
        }
        else
        {
            ValidateReprovisionResumeSnapshot(request, snapshot, advancedEpoch);
        }
    }

    private static void ValidateInitialResumeSnapshot(
        OwnerTrustExecutionRequestV1 request,
        OwnerTrustMutationSnapshotV1 snapshot,
        long advancedEpoch)
    {
        if (snapshot.Stage is OwnerTrustTransitionStageV1.OldTrustRetired or
            OwnerTrustTransitionStageV1.OldKeyDestroyed ||
            snapshot.Stage <= OwnerTrustTransitionStageV1.Retiring &&
            (snapshot.Trust is not null || snapshot.Key is not null) ||
            snapshot.Stage == OwnerTrustTransitionStageV1.NewKeyCreated &&
            (snapshot.Trust is not null || snapshot.Key is null) ||
            snapshot.Stage == OwnerTrustTransitionStageV1.NewTrustWritten &&
            !IsExpectedNewTrust(request, snapshot, advancedEpoch))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    private static void ValidateReprovisionResumeSnapshot(
        OwnerTrustExecutionRequestV1 request,
        OwnerTrustMutationSnapshotV1 snapshot,
        long advancedEpoch)
    {
        if (snapshot.Stage <= OwnerTrustTransitionStageV1.Retiring)
        {
            if (!IsExpectedCurrentTrust(request, snapshot.Trust, active: true) ||
                snapshot.Trust!.RetirementEpoch != request.ExpectedRetirementEpoch)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            return;
        }

        if (!snapshot.RetiredTrustRootIds.Contains(
                request.ExpectedCurrentTrustRootId!,
                StringComparer.Ordinal))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        if (snapshot.Stage < OwnerTrustTransitionStageV1.NewTrustWritten)
        {
            if (!IsExpectedCurrentTrust(request, snapshot.Trust, active: false) ||
                snapshot.Trust!.RetirementEpoch != advancedEpoch ||
                snapshot.Stage == OwnerTrustTransitionStageV1.OldKeyDestroyed &&
                snapshot.Key is not null ||
                snapshot.Stage == OwnerTrustTransitionStageV1.NewKeyCreated &&
                snapshot.Key is null)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            return;
        }

        if (!IsExpectedNewTrust(request, snapshot, advancedEpoch))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    private static bool IsExpectedCurrentTrust(
        OwnerTrustExecutionRequestV1 request,
        OwnerTrustDurableTrustV1? trust,
        bool active) =>
        trust is not null && trust.Active == active &&
        OwnerApprovalTrustRootV1.FixedEquals(
            trust.TrustRootId,
            request.ExpectedCurrentTrustRootId!) &&
        OwnerApprovalTrustRootV1.FixedEquals(
            trust.TrustDocumentSha256,
            request.ExpectedCurrentTrustDocumentSha256!);

    private static bool IsExpectedNewTrust(
        OwnerTrustExecutionRequestV1 request,
        OwnerTrustMutationSnapshotV1 snapshot,
        long advancedEpoch) =>
        snapshot.Trust is not null && snapshot.Trust.Active &&
        snapshot.Trust.RetirementEpoch == advancedEpoch &&
        OwnerApprovalTrustRootV1.FixedEquals(
            snapshot.Trust.TrustRootId,
            request.NewTrustRootId) &&
        snapshot.Key is not null &&
        OwnerApprovalTrustRootV1.FixedEquals(
            snapshot.Trust.VerificationKeyIdSha256,
            snapshot.Key.VerificationKeyIdSha256) &&
        !snapshot.RetiredTrustRootIds.Contains(
            request.NewTrustRootId,
            StringComparer.Ordinal);

    private static void ValidateRequest(OwnerTrustExecutionRequestV1 request)
    {
        if (!ContractPatterns.IsRunId(request.TransitionId) ||
            !ContractPatterns.IsRunId(request.NewTrustRootId) ||
            request.TransitionId == request.NewTrustRootId ||
            request.ExpectedRetirementEpoch < 0 ||
            request.ValidFromUtc.Offset != TimeSpan.Zero ||
            request.ValidUntilUtc.Offset != TimeSpan.Zero ||
            request.ValidUntilUtc <= request.ValidFromUtc ||
            request.ValidUntilUtc - request.ValidFromUtc > TimeSpan.FromDays(366) ||
            !ContractPatterns.IsSha256(request.ExpectedStateSha256) ||
            !ContractPatterns.IsSha256(request.ApprovedPlanSha256))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        bool reprovision = request.Operation ==
            OwnerTrustOperationV1.DestroyAndReprovision;
        if (reprovision !=
            (request.ExpectedCurrentTrustRootId is not null &&
             request.ExpectedCurrentTrustDocumentSha256 is not null) ||
            (reprovision && OwnerApprovalTrustRootV1.FixedEquals(
                request.NewTrustRootId,
                request.ExpectedCurrentTrustRootId!)) ||
            (request.ExpectedCurrentTrustRootId is not null &&
             !ContractPatterns.IsRunId(request.ExpectedCurrentTrustRootId)) ||
            (request.ExpectedCurrentTrustDocumentSha256 is not null &&
             !ContractPatterns.IsSha256(request.ExpectedCurrentTrustDocumentSha256)))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
    }
}

internal static class OwnerTrustAdmissionV1
{
    internal static bool IsAdmitted(OwnerTrustMutationSnapshotV1 snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        OwnerTrustEnvironmentSnapshotV1 environment = snapshot.Environment;
        OwnerTrustDurableTrustV1? trust = snapshot.Trust;
        OwnerTrustDurableKeyV1? key = snapshot.Key;
        return environment.InspectionComplete && environment.Administrator &&
            environment.StorageSafe && environment.Tpm20Present &&
            environment.PlatformCryptoProviderPresent &&
            environment.PlatformCryptoProviderP256Supported &&
            environment.RetirementAnchorReadSucceeded &&
            environment.RetirementAnchorSupported &&
            environment.TrustRootStateKnown && environment.TrustRootPresent &&
            environment.TrustRootValid && environment.KeyStateKnown &&
            environment.KeyPresent && environment.KeyMatchesTrust &&
            snapshot.PendingRequestSha256 is null &&
            snapshot.Stage == OwnerTrustTransitionStageV1.Complete &&
            snapshot.LastCompletedEpoch == snapshot.RetirementEpoch &&
            snapshot.LastCompletedRequestSha256 is not null &&
            ContractPatterns.IsSha256(snapshot.LastCompletedRequestSha256) &&
            trust is not null && trust.Active &&
            trust.RetirementEpoch == snapshot.RetirementEpoch &&
            OwnerApprovalTrustRootV1.FixedEquals(
                trust.ProvisioningRequestSha256,
                snapshot.LastCompletedRequestSha256) &&
            key is not null && HasValidP256Material(key) &&
            OwnerApprovalTrustRootV1.FixedEquals(
                trust.VerificationKeyIdSha256,
                key.VerificationKeyIdSha256) &&
            !snapshot.RetiredTrustRootIds.Contains(
                trust.TrustRootId,
                StringComparer.Ordinal);
    }

    internal static void RequireAdmitted(
        OwnerTrustMutationSnapshotV1 snapshot,
        OwnerApprovalTrustRootV1 loadedTrust)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(loadedTrust);
        OwnerTrustDurableTrustV1? anchoredTrust = snapshot.Trust;
        OwnerTrustDurableKeyV1? liveKey = snapshot.Key;
        if (!IsAdmitted(snapshot) || anchoredTrust is null || liveKey is null ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                anchoredTrust.TrustRootId, loadedTrust.TrustRootId) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                anchoredTrust.TrustDocumentSha256,
                loadedTrust.TrustDocumentSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                anchoredTrust.VerificationKeyIdSha256,
                loadedTrust.VerificationKeyIdSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                liveKey.VerificationKeyIdSha256,
                loadedTrust.VerificationKeyIdSha256))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    internal static bool HasValidP256Material(OwnerTrustDurableKeyV1 key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (!ContractPatterns.IsSha256(key.VerificationKeyIdSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                StrictJson.Sha256Hex(key.SubjectPublicKeyInfo),
                key.VerificationKeyIdSha256))
        {
            return false;
        }
        try
        {
            using ECDsa verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(
                key.SubjectPublicKeyInfo,
                out int consumed);
            if (consumed != key.SubjectPublicKeyInfo.Length)
            {
                return false;
            }
            OwnerApprovalTrustRootV1.RequireP256Key(verifier);
            return true;
        }
        catch (Exception exception) when (
            exception is CryptographicException or ArgumentException or
                OperatorException)
        {
            return false;
        }
    }
}

internal static class OwnerTrustDocumentFactoryV1
{
    internal static byte[] CreateActive(
        string trustRootId,
        byte[] subjectPublicKeyInfo,
        DateTimeOffset validFromUtc,
        DateTimeOffset validUntilUtc)
    {
        ArgumentNullException.ThrowIfNull(subjectPublicKeyInfo);
        if (!ContractPatterns.IsRunId(trustRootId) ||
            validFromUtc.Offset != TimeSpan.Zero ||
            validUntilUtc.Offset != TimeSpan.Zero ||
            validUntilUtc <= validFromUtc ||
            validUntilUtc - validFromUtc > TimeSpan.FromDays(366))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        using ECDsa verifier = ECDsa.Create();
        verifier.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out int consumed);
        if (consumed != subjectPublicKeyInfo.Length)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
        OwnerApprovalTrustRootV1.RequireP256Key(verifier);

        JsonElement value = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = OwnerApprovalTrustRootV1.Schema,
            ["trustRootId"] = trustRootId,
            ["revision"] = 1,
            ["status"] = OwnerApprovalTrustRootV1.ActiveStatus,
            ["signatureAlgorithm"] = DetachedOwnerGrantVerifierV4.SignatureAlgorithm,
            ["verificationKeyIdSha256"] = StrictJson.Sha256Hex(subjectPublicKeyInfo),
            ["subjectPublicKeyInfoBase64"] =
                Convert.ToBase64String(subjectPublicKeyInfo),
            ["validFromUtc"] = OwnerApprovalTime.FormatUtc(validFromUtc),
            ["validUntilUtc"] = OwnerApprovalTime.FormatUtc(validUntilUtc),
            ["revokedBeforeUtc"] = null,
            ["revokedGrantIds"] = Array.Empty<string>(),
        });
        byte[] canonical = StrictJson.Canonicalize(value);
        _ = OwnerApprovalTrustRootV1.Parse(canonical);
        return canonical;
    }
}
