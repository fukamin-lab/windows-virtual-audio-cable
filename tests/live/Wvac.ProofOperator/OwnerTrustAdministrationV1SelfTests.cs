using System.Security.Cryptography;

namespace Wvac.ProofOperator;

internal static class OwnerTrustAdministrationV1SelfTests
{
    private static readonly DateTimeOffset ValidFrom = new(
        2026, 8, 30, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset ValidUntil = ValidFrom.AddDays(365);
    private const string InitialTransitionId =
        "a1111111-1111-4111-8111-111111111111";
    private const string InitialTrustRootId =
        "a2222222-2222-4222-8222-222222222222";
    private const string ReprovisionTransitionId =
        "b1111111-1111-4111-8111-111111111111";
    private const string ReprovisionTrustRootId =
        "b2222222-2222-4222-8222-222222222222";

    internal static void Run()
    {
        InitialProvisioning();
        DestroyAndReprovisionAfterKeyLoss();
        ActiveLeaseConsumedClaimAndProductionRunBlockers();
        SharedAdmissionLeaseBlocksExclusiveMutation();
        ProductionPrepareInspectAndDryRunAreReadOnly();
        CrashRecoveryAtEveryMutationBoundary();
        RestoredOldTrustAndLedgerCannotReactivate();
        LaggingLedgerAndForeignCompletionAreRejected();
        RetiredOrCurrentRootIdRejectedBeforeMutation();
        AdmissionRecomputesLiveP256KeyDigest();
        InjectedSignerUsesExactPlatformKeyPolicy();
    }

    private static void InitialProvisioning()
    {
        using FakeOwnerTrustMutationPort port =
            FakeOwnerTrustMutationPort.CreateInitial();
        OwnerTrustExecutionRequestV1 request = CreateRequest(
            OwnerTrustOperationV1.InitialProvisioning,
            port,
            InitialTransitionId,
            InitialTrustRootId);

        OwnerTrustPreparationResultV1 preparation =
            ProductionOwnerTrustPreparationV1.Prepare(
                request.Operation,
                port.Inspect().Environment);
        Require(preparation.Ready);
        Require(!preparation.MutatesSystem);
        Require(preparation.Steps.Count == 9);
        Require(preparation.Steps.All(static step =>
            !string.IsNullOrWhiteSpace(step.FailureEffect)));

        OwnerTrustMutationSnapshotV1 completed =
            OwnerTrustProvisioningCoordinatorV1.Execute(request, port);
        Require(OwnerTrustAdmissionV1.IsAdmitted(completed));
        Require(completed.RetirementEpoch == 1);
        Require(completed.LastCompletedEpoch == 1);
        Require(completed.Trust?.TrustRootId == InitialTrustRootId);
        Require(completed.Key is not null);
        Require(completed.RetiredTrustRootIds.Count == 0);
        Require(port.MutationCount == 6);

        OwnerTrustMutationSnapshotV1 replay =
            OwnerTrustProvisioningCoordinatorV1.Execute(request, port);
        Require(OwnerTrustAdmissionV1.IsAdmitted(replay));
        Require(port.MutationCount == 6);
    }

    private static void DestroyAndReprovisionAfterKeyLoss()
    {
        using FakeOwnerTrustMutationPort port =
            FakeOwnerTrustMutationPort.CreateExisting(keyPresent: false);
        OwnerTrustMutationSnapshotV1 before = port.Inspect();
        string oldTrustRootId = before.Trust!.TrustRootId;
        OwnerTrustExecutionRequestV1 request = CreateRequest(
            OwnerTrustOperationV1.DestroyAndReprovision,
            port,
            ReprovisionTransitionId,
            ReprovisionTrustRootId);

        OwnerTrustPreparationResultV1 preparation =
            ProductionOwnerTrustPreparationV1.Prepare(
                request.Operation,
                before.Environment);
        Require(preparation.Ready);
        Require(preparation.Steps.Count == 11);

        OwnerTrustMutationSnapshotV1 completed =
            OwnerTrustProvisioningCoordinatorV1.Execute(request, port);
        Require(OwnerTrustAdmissionV1.IsAdmitted(completed));
        Require(completed.RetirementEpoch == 2);
        Require(completed.Trust?.TrustRootId == ReprovisionTrustRootId);
        Require(completed.RetiredTrustRootIds.SequenceEqual([oldTrustRootId]));
        Require(completed.Key is not null);
        Require(completed.Trust!.VerificationKeyIdSha256 ==
            completed.Key!.VerificationKeyIdSha256);
    }

    private static void ActiveLeaseConsumedClaimAndProductionRunBlockers()
    {
        using FakeOwnerTrustMutationPort port =
            FakeOwnerTrustMutationPort.CreateExisting(keyPresent: true);
        OwnerTrustEnvironmentSnapshotV1 clean = port.Inspect().Environment;
        RequireReason(clean with { ActiveLeasePresent = true },
            "active_approval_lease");
        RequireReason(clean with { ConsumedClaimPresent = true },
            "consumed_claim_present");
        RequireReason(clean with { ProductionRunRootPresent = true },
            "production_run_root_present");
        RequireReason(clean with { AmbiguousResidue = true },
            "ambiguous_residue");
        RequireReason(clean with { StorageSafe = false }, "unsafe_storage");
        RequireReason(clean with { RetirementAnchorSupported = false },
            "tpm_monotonic_retirement_anchor_not_proven");

        using FakeOwnerTrustMutationPort raced =
            FakeOwnerTrustMutationPort.CreateExisting(keyPresent: true);
        OwnerTrustExecutionRequestV1 request = CreateRequest(
            OwnerTrustOperationV1.DestroyAndReprovision,
            raced,
            ReprovisionTransitionId,
            ReprovisionTrustRootId);
        raced.InjectConsumedClaimOnAcquire = true;
        ExpectApprovalRequired(() =>
            OwnerTrustProvisioningCoordinatorV1.Execute(request, raced));
        Require(raced.Inspect().RetirementEpoch == 1);

        using FakeOwnerTrustMutationPort trustDrifted =
            FakeOwnerTrustMutationPort.CreateExisting(keyPresent: true);
        OwnerTrustExecutionRequestV1 trustDriftRequest = CreateRequest(
            OwnerTrustOperationV1.DestroyAndReprovision,
            trustDrifted,
            ReprovisionTransitionId,
            ReprovisionTrustRootId);
        trustDrifted.InjectTrustDocumentDriftOnAcquire = true;
        ExpectApprovalRequired(() =>
            OwnerTrustProvisioningCoordinatorV1.Execute(
                trustDriftRequest,
                trustDrifted));
        Require(trustDrifted.MutationCount == 0);

        using FakeOwnerTrustMutationPort epochDrifted =
            FakeOwnerTrustMutationPort.CreateExisting(keyPresent: true);
        OwnerTrustExecutionRequestV1 epochDriftRequest = CreateRequest(
            OwnerTrustOperationV1.DestroyAndReprovision,
            epochDrifted,
            ReprovisionTransitionId,
            ReprovisionTrustRootId);
        epochDrifted.InjectEpochDriftOnAcquire = true;
        ExpectApprovalRequired(() =>
            OwnerTrustProvisioningCoordinatorV1.Execute(
                epochDriftRequest,
                epochDrifted));
        Require(epochDrifted.MutationCount == 0);
    }

    private static void CrashRecoveryAtEveryMutationBoundary()
    {
        for (int crash = 1; crash <= 6; crash++)
        {
            using FakeOwnerTrustMutationPort port =
                FakeOwnerTrustMutationPort.CreateInitial();
            OwnerTrustExecutionRequestV1 request = CreateRequest(
                OwnerTrustOperationV1.InitialProvisioning,
                port,
                InitialTransitionId,
                InitialTrustRootId);
            port.CrashAfterMutation = crash;
            ExpectCrash(() => OwnerTrustProvisioningCoordinatorV1.Execute(request, port));
            Require(OwnerTrustAdmissionV1.IsAdmitted(port.Inspect()) == (crash == 6));
            port.CrashAfterMutation = null;
            Require(OwnerTrustAdmissionV1.IsAdmitted(
                OwnerTrustProvisioningCoordinatorV1.Execute(request, port)));
        }

        for (int crash = 1; crash <= 8; crash++)
        {
            using FakeOwnerTrustMutationPort port =
                FakeOwnerTrustMutationPort.CreateExisting(keyPresent: true);
            OwnerTrustExecutionRequestV1 request = CreateRequest(
                OwnerTrustOperationV1.DestroyAndReprovision,
                port,
                ReprovisionTransitionId,
                ReprovisionTrustRootId);
            port.CrashAfterMutation = crash;
            ExpectCrash(() => OwnerTrustProvisioningCoordinatorV1.Execute(request, port));
            Require(OwnerTrustAdmissionV1.IsAdmitted(port.Inspect()) == (crash == 8));
            port.CrashAfterMutation = null;
            Require(OwnerTrustAdmissionV1.IsAdmitted(
                OwnerTrustProvisioningCoordinatorV1.Execute(request, port)));
        }
    }

    private static void SharedAdmissionLeaseBlocksExclusiveMutation()
    {
        using FakeOwnerTrustMutationPort port =
            FakeOwnerTrustMutationPort.CreateExisting(keyPresent: true);
        OwnerTrustExecutionRequestV1 request = CreateRequest(
            OwnerTrustOperationV1.DestroyAndReprovision,
            port,
            ReprovisionTransitionId,
            ReprovisionTrustRootId);
        long epochBefore = port.Inspect().RetirementEpoch;
        using (IOwnerTrustAdmissionLeaseV1 admissionLease =
            port.AcquireSharedAdmissionLeaseAndRead())
        {
            Require(OwnerTrustAdmissionV1.IsAdmitted(admissionLease.Snapshot));
            ExpectApprovalRequired(() =>
                OwnerTrustProvisioningCoordinatorV1.Execute(request, port));
            Require(port.MutationCount == 0);
            Require(port.Inspect().RetirementEpoch == epochBefore);
            Require(port.Inspect().PendingRequestSha256 is null);
            Require(port.Inspect().Stage == OwnerTrustTransitionStageV1.Complete);
        }
        Require(port.Inspect().RetirementEpoch == epochBefore);
    }

    private static void ProductionPrepareInspectAndDryRunAreReadOnly()
    {
        OwnerTrustEnvironmentSnapshotV1 snapshot =
            FakeOwnerTrustMutationPort.CreateInitialEnvironmentForInspection();
        var inspector = new FakeReadOnlyInspector(snapshot);
        var dryRun = new ProductionOwnerTrustDryRunV1(inspector);
        Require(dryRun.Inspect() == snapshot);
        OwnerTrustPreparationResultV1 prepared =
            dryRun.Prepare(OwnerTrustOperationV1.InitialProvisioning);
        OwnerTrustPreparationResultV1 planned =
            dryRun.DryRun(OwnerTrustOperationV1.InitialProvisioning);
        Require(prepared.Ready && planned.Ready);
        Require(!prepared.MutatesSystem && !planned.MutatesSystem);
        Require(prepared.PlanSha256 == planned.PlanSha256);
        Require(inspector.ReadCount == 3);
    }

    private static void RestoredOldTrustAndLedgerCannotReactivate()
    {
        using FakeOwnerTrustMutationPort port =
            FakeOwnerTrustMutationPort.CreateExisting(keyPresent: true);
        OwnerTrustExecutionRequestV1 request = CreateRequest(
            OwnerTrustOperationV1.DestroyAndReprovision,
            port,
            ReprovisionTransitionId,
            ReprovisionTrustRootId);
        Require(OwnerTrustAdmissionV1.IsAdmitted(
            OwnerTrustProvisioningCoordinatorV1.Execute(request, port)));

        port.RestoreOldTrustKeyAndLedgerWithoutRollingBackAnchor();
        OwnerTrustMutationSnapshotV1 restored = port.Inspect();
        Require(restored.Trust?.RetirementEpoch == 1);
        Require(restored.RetirementEpoch == 2);
        Require(!OwnerTrustAdmissionV1.IsAdmitted(restored));
    }

    private static void AdmissionRecomputesLiveP256KeyDigest()
    {
        using FakeOwnerTrustMutationPort port =
            FakeOwnerTrustMutationPort.CreateInitial();
        OwnerTrustExecutionRequestV1 request = CreateRequest(
            OwnerTrustOperationV1.InitialProvisioning,
            port,
            InitialTransitionId,
            InitialTrustRootId);
        OwnerTrustMutationSnapshotV1 completed =
            OwnerTrustProvisioningCoordinatorV1.Execute(request, port);
        OwnerTrustMutationSnapshotV1 tampered = completed with
        {
            Key = completed.Key! with
            {
                SubjectPublicKeyInfo = [1, 2, 3],
            },
        };
        Require(!OwnerTrustAdmissionV1.IsAdmitted(tampered));
    }

    private static void LaggingLedgerAndForeignCompletionAreRejected()
    {
        using FakeOwnerTrustMutationPort lagging =
            FakeOwnerTrustMutationPort.CreateInitialWithAnchorGap();
        OwnerTrustExecutionRequestV1 laggingRequest = CreateRequest(
            OwnerTrustOperationV1.InitialProvisioning,
            lagging,
            InitialTransitionId,
            InitialTrustRootId);
        ExpectApprovalRequired(() =>
            OwnerTrustProvisioningCoordinatorV1.Execute(
                laggingRequest,
                lagging));
        Require(lagging.MutationCount == 0);

        using FakeOwnerTrustMutationPort foreignRequest =
            FakeOwnerTrustMutationPort.CreateInitial();
        OwnerTrustExecutionRequestV1 foreignRequestValue = CreateRequest(
            OwnerTrustOperationV1.InitialProvisioning,
            foreignRequest,
            InitialTransitionId,
            InitialTrustRootId);
        foreignRequest.InjectDifferentCompletedRequest = true;
        ExpectStateUnavailable(() =>
            OwnerTrustProvisioningCoordinatorV1.Execute(
                foreignRequestValue,
                foreignRequest));

        using FakeOwnerTrustMutationPort foreignRoot =
            FakeOwnerTrustMutationPort.CreateInitial();
        OwnerTrustExecutionRequestV1 foreignRootRequest = CreateRequest(
            OwnerTrustOperationV1.InitialProvisioning,
            foreignRoot,
            InitialTransitionId,
            InitialTrustRootId);
        foreignRoot.InjectDifferentCompletedTrustRoot = true;
        ExpectStateUnavailable(() =>
            OwnerTrustProvisioningCoordinatorV1.Execute(
                foreignRootRequest,
                foreignRoot));
        int foreignRootMutationCount = foreignRoot.MutationCount;
        ExpectApprovalRequired(() =>
            OwnerTrustProvisioningCoordinatorV1.Execute(
                foreignRootRequest,
                foreignRoot));
        Require(foreignRoot.MutationCount == foreignRootMutationCount);
    }

    private static void RetiredOrCurrentRootIdRejectedBeforeMutation()
    {
        using FakeOwnerTrustMutationPort currentId =
            FakeOwnerTrustMutationPort.CreateExisting(keyPresent: true);
        string existingRootId = currentId.Inspect().Trust!.TrustRootId;
        OwnerTrustExecutionRequestV1 currentIdRequest = CreateRequest(
            OwnerTrustOperationV1.DestroyAndReprovision,
            currentId,
            ReprovisionTransitionId,
            existingRootId);
        ExpectInvalidRequest(() =>
            OwnerTrustProvisioningCoordinatorV1.Execute(
                currentIdRequest,
                currentId));
        Require(currentId.MutationCount == 0);

        using FakeOwnerTrustMutationPort retiredId =
            FakeOwnerTrustMutationPort.CreateExisting(keyPresent: true);
        retiredId.AddRetiredTrustRootForTest(ReprovisionTrustRootId);
        OwnerTrustExecutionRequestV1 retiredIdRequest = CreateRequest(
            OwnerTrustOperationV1.DestroyAndReprovision,
            retiredId,
            ReprovisionTransitionId,
            ReprovisionTrustRootId);
        ExpectApprovalRequired(() =>
            OwnerTrustProvisioningCoordinatorV1.Execute(
                retiredIdRequest,
                retiredId));
        Require(retiredId.MutationCount == 0);
    }

    private static void InjectedSignerUsesExactPlatformKeyPolicy()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] publicKey = key.ExportSubjectPublicKeyInfo();
        byte[] trustBytes = OwnerTrustDocumentFactoryV1.CreateActive(
            "c1111111-1111-4111-8111-111111111111",
            publicKey,
            now.AddMinutes(-5),
            now.AddDays(1));
        try
        {
            OwnerApprovalTrustRootV1 trust =
                OwnerApprovalTrustRootV1.Parse(trustBytes);
            var provider = new FakeSigningKeyProvider(key);
            var service = new OwnerTrustSigningServiceV1(provider);
            var evidence = new PreapprovalEvidence(
                new string('a', 40),
                new string('b', 40),
                new string('c', 40),
                new string('d', 40),
                new string('e', 64),
                new string('f', 64),
                new string('1', 64));
            const string runId = "c2222222-2222-4222-8222-222222222222";
            OwnerApprovalSigningRequestV4 signingRequest =
                OwnerApprovalSigningRequestV4.Create(evidence, runId);
            var issuance = new DetachedOwnerGrantIssuanceV4(
                "c3333333-3333-4333-8333-333333333333",
                runId,
                now,
                now.AddMinutes(20));
            byte[] envelope = service.Issue(
                issuance,
                signingRequest,
                trust,
                now);
            VerifiedDetachedOwnerGrantV4 verified =
                new DetachedOwnerGrantVerifierV4(trust).Verify(
                    envelope,
                    signingRequest.Expectation);
            Require(verified.GrantId == issuance.GrantId);
            Require(provider.OpenCount == 1);
            CryptographicOperations.ZeroMemory(envelope);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicKey);
            CryptographicOperations.ZeroMemory(trustBytes);
        }
    }

    private static OwnerTrustExecutionRequestV1 CreateRequest(
        OwnerTrustOperationV1 operation,
        FakeOwnerTrustMutationPort port,
        string transitionId,
        string newTrustRootId)
    {
        OwnerTrustMutationSnapshotV1 snapshot = port.Inspect();
        OwnerTrustPreparationResultV1 preparation =
            ProductionOwnerTrustPreparationV1.Prepare(
                operation,
                snapshot.Environment);
        Require(preparation.Ready);
        return new OwnerTrustExecutionRequestV1(
            operation,
            transitionId,
            newTrustRootId,
            operation == OwnerTrustOperationV1.DestroyAndReprovision
                ? snapshot.Trust!.TrustRootId
                : null,
            operation == OwnerTrustOperationV1.DestroyAndReprovision
                ? snapshot.Trust!.TrustDocumentSha256
                : null,
            snapshot.RetirementEpoch,
            ValidFrom,
            ValidUntil,
            preparation.StateSha256,
            preparation.PlanSha256);
    }

    private static void RequireReason(
        OwnerTrustEnvironmentSnapshotV1 snapshot,
        string expected)
    {
        OwnerTrustPreparationResultV1 result =
            ProductionOwnerTrustPreparationV1.Prepare(
                OwnerTrustOperationV1.DestroyAndReprovision,
                snapshot);
        Require(!result.Ready);
        Require(result.Reason == expected);
        Require(!result.MutatesSystem);
        Require(result.Steps.Count == 11);
    }

    private static void ExpectCrash(Action action)
    {
        try
        {
            action();
            throw new InvalidOperationException();
        }
        catch (InjectedOwnerTrustCrashException)
        {
        }
    }

    private static void ExpectApprovalRequired(Action action)
    {
        try
        {
            action();
            throw new InvalidOperationException();
        }
        catch (OperatorException exception) when (
            exception.Reason == OperatorReason.ApprovalRequired)
        {
        }
    }

    private static void ExpectStateUnavailable(Action action)
    {
        try
        {
            action();
            throw new InvalidOperationException();
        }
        catch (OperatorException exception) when (
            exception.Reason == OperatorReason.StateUnavailable)
        {
        }
    }

    private static void ExpectInvalidRequest(Action action)
    {
        try
        {
            action();
            throw new InvalidOperationException();
        }
        catch (OperatorException exception) when (
            exception.Reason == OperatorReason.InvalidRequest)
        {
        }
    }

    private static void Require(bool condition)
    {
        if (!condition)
        {
            throw new InvalidOperationException();
        }
    }

    private sealed class FakeSigningKeyProvider : IOwnerTrustSigningKeyProviderV1
    {
        private ECDsa? _key;

        internal FakeSigningKeyProvider(ECDsa key)
        {
            _key = key ?? throw new ArgumentNullException(nameof(key));
        }

        internal int OpenCount { get; private set; }

        public OwnerTrustSigningKeyLeaseV1 Open()
        {
            ECDsa key = _key ?? throw new InvalidOperationException();
            _key = null;
            OpenCount++;
            return new OwnerTrustSigningKeyLeaseV1(
                key,
                new OwnerTrustSigningKeyMetadataV1(
                    OwnerTrustKeyPolicyV1.ProviderName,
                    CngAlgorithm.ECDsaP256.Algorithm,
                    256,
                    CngExportPolicies.None,
                    CngKeyUsages.Signing,
                    IsMachineKey: false));
        }
    }

    private sealed class FakeReadOnlyInspector : IOwnerTrustReadOnlyInspectorV1
    {
        private readonly OwnerTrustEnvironmentSnapshotV1 _snapshot;

        internal FakeReadOnlyInspector(OwnerTrustEnvironmentSnapshotV1 snapshot)
        {
            _snapshot = snapshot;
        }

        internal int ReadCount { get; private set; }

        public OwnerTrustEnvironmentSnapshotV1 Inspect()
        {
            ReadCount++;
            return _snapshot;
        }
    }

    private sealed class FakeOwnerTrustMutationPort :
        IOwnerTrustMutationPortV1,
        IDisposable
    {
        private OwnerTrustEnvironmentSnapshotV1 _environment;
        private long _retirementEpoch;
        private long _lastCompletedEpoch;
        private string? _lastCompletedRequestSha256;
        private string? _pendingRequestSha256;
        private OwnerTrustTransitionStageV1 _stage;
        private OwnerTrustDurableTrustV1? _trust;
        private OwnerTrustDurableKeyV1? _key;
        private readonly List<string> _retiredTrustRootIds = [];
        private readonly OwnerTrustDurableTrustV1? _originalTrust;
        private readonly OwnerTrustDurableKeyV1? _originalKey;
        private readonly long _originalLastCompletedEpoch;
        private bool _leaseHeld;
        private int _disposed;

        private FakeOwnerTrustMutationPort(
            OwnerTrustEnvironmentSnapshotV1 environment,
            long retirementEpoch,
            long lastCompletedEpoch,
            string? lastCompletedRequestSha256,
            OwnerTrustTransitionStageV1 stage,
            OwnerTrustDurableTrustV1? trust,
            OwnerTrustDurableKeyV1? key)
        {
            _environment = environment;
            _retirementEpoch = retirementEpoch;
            _lastCompletedEpoch = lastCompletedEpoch;
            _lastCompletedRequestSha256 = lastCompletedRequestSha256;
            _stage = stage;
            _trust = trust;
            _key = key;
            _originalTrust = CloneTrust(trust);
            _originalKey = CloneKey(key);
            _originalLastCompletedEpoch = lastCompletedEpoch;
        }

        internal int? CrashAfterMutation { get; set; }

        internal bool InjectConsumedClaimOnAcquire { get; set; }

        internal bool InjectTrustDocumentDriftOnAcquire { get; set; }

        internal bool InjectEpochDriftOnAcquire { get; set; }

        internal bool InjectDifferentCompletedRequest { get; set; }

        internal bool InjectDifferentCompletedTrustRoot { get; set; }

        internal int MutationCount { get; private set; }

        internal static OwnerTrustEnvironmentSnapshotV1
            CreateInitialEnvironmentForInspection() =>
            ReadyEnvironment(trustPresent: false, keyPresent: false);

        internal static FakeOwnerTrustMutationPort CreateInitial() => new(
            ReadyEnvironment(trustPresent: false, keyPresent: false),
            retirementEpoch: 0,
            lastCompletedEpoch: 0,
            lastCompletedRequestSha256: null,
            OwnerTrustTransitionStageV1.None,
            trust: null,
            key: null);

        internal static FakeOwnerTrustMutationPort CreateInitialWithAnchorGap() => new(
            ReadyEnvironment(trustPresent: false, keyPresent: false),
            retirementEpoch: 1,
            lastCompletedEpoch: 0,
            lastCompletedRequestSha256: null,
            OwnerTrustTransitionStageV1.None,
            trust: null,
            key: null);

        internal void AddRetiredTrustRootForTest(string trustRootId)
        {
            _retiredTrustRootIds.Add(trustRootId);
        }

        internal static FakeOwnerTrustMutationPort CreateExisting(bool keyPresent)
        {
            string completedRequestSha256 = new('c', 64);
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] publicKey = key.ExportSubjectPublicKeyInfo();
            byte[] trustBytes = OwnerTrustDocumentFactoryV1.CreateActive(
                "d1111111-1111-4111-8111-111111111111",
                publicKey,
                ValidFrom,
                ValidUntil);
            try
            {
                OwnerApprovalTrustRootV1 parsed =
                    OwnerApprovalTrustRootV1.Parse(trustBytes);
                OwnerTrustDurableTrustV1 trust = new(
                    parsed.TrustRootId,
                    parsed.VerificationKeyIdSha256,
                    parsed.TrustDocumentSha256,
                    completedRequestSha256,
                    RetirementEpoch: 1,
                    Active: true);
                OwnerTrustDurableKeyV1? durableKey = keyPresent
                    ? new(parsed.VerificationKeyIdSha256, publicKey.ToArray())
                    : null;
                return new FakeOwnerTrustMutationPort(
                    ReadyEnvironment(trustPresent: true, keyPresent),
                    retirementEpoch: 1,
                    lastCompletedEpoch: 1,
                    lastCompletedRequestSha256: completedRequestSha256,
                    OwnerTrustTransitionStageV1.Complete,
                    trust,
                    durableKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(publicKey);
                CryptographicOperations.ZeroMemory(trustBytes);
            }
        }

        public OwnerTrustMutationSnapshotV1 Inspect()
        {
            ThrowIfDisposed();
            return new OwnerTrustMutationSnapshotV1(
                _environment,
                _retirementEpoch,
                _lastCompletedEpoch,
                _lastCompletedRequestSha256,
                _pendingRequestSha256,
                _stage,
                CloneTrust(_trust),
                CloneKey(_key),
                _retiredTrustRootIds.ToArray());
        }

        public IOwnerTrustMutationLeaseV1 AcquireExclusiveTrustLeaseAndRecheck(
            OwnerTrustExecutionRequestV1 request)
        {
            ThrowIfDisposed();
            if (_leaseHeld || _environment.ActiveLeasePresent)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            if (_environment.ConsumedClaimPresent ||
                _environment.ProductionRunRootPresent ||
                _environment.AmbiguousResidue)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            _leaseHeld = true;
            if (InjectConsumedClaimOnAcquire)
            {
                _environment = _environment with { ConsumedClaimPresent = true };
            }
            if (InjectTrustDocumentDriftOnAcquire && _trust is not null)
            {
                _trust = _trust with
                {
                    TrustDocumentSha256 = new string('f', 64),
                };
            }
            if (InjectEpochDriftOnAcquire)
            {
                _retirementEpoch = checked(_retirementEpoch + 1);
            }
            return new FakeMutationLease(this);
        }

        public IOwnerTrustAdmissionLeaseV1 AcquireSharedAdmissionLeaseAndRead()
        {
            ThrowIfDisposed();
            if (_leaseHeld)
            {
                throw new OperatorException(OperatorReason.StateUnavailable);
            }
            _leaseHeld = true;
            return new FakeAdmissionLease(this, Inspect());
        }

        public void RecordPreparedTransition(
            OwnerTrustExecutionRequestV1 request,
            string requestSha256,
            long expectedRetirementEpoch)
        {
            RequireLease();
            if (_pendingRequestSha256 is null)
            {
                Require(_retirementEpoch == expectedRetirementEpoch);
                _pendingRequestSha256 = requestSha256;
                _stage = OwnerTrustTransitionStageV1.Prepared;
                Mutated();
                return;
            }
            Require(_pendingRequestSha256 == requestSha256);
            Require(_stage >= OwnerTrustTransitionStageV1.Prepared &&
                _stage < OwnerTrustTransitionStageV1.Complete);
            Require(_retirementEpoch == expectedRetirementEpoch ||
                _retirementEpoch == checked(expectedRetirementEpoch + 1));
        }

        public long AdvanceRetirementEpoch(long expectedEpoch, string requestSha256)
        {
            RequireLease();
            Require(_pendingRequestSha256 == requestSha256);
            Require(_stage >= OwnerTrustTransitionStageV1.Prepared &&
                _stage < OwnerTrustTransitionStageV1.Complete);
            if (_retirementEpoch == expectedEpoch)
            {
                Require(_stage == OwnerTrustTransitionStageV1.Prepared);
                _retirementEpoch = checked(_retirementEpoch + 1);
                Mutated();
            }
            else
            {
                Require(_retirementEpoch == checked(expectedEpoch + 1));
            }
            return _retirementEpoch;
        }

        public void RecordRetiringTransition(
            OwnerTrustExecutionRequestV1 request,
            string requestSha256,
            long retirementEpoch)
        {
            RequirePending(requestSha256, retirementEpoch);
            if (_stage < OwnerTrustTransitionStageV1.Retiring)
            {
                _stage = OwnerTrustTransitionStageV1.Retiring;
                Mutated();
            }
        }

        public void RetireCurrentTrust(
            OwnerTrustExecutionRequestV1 request,
            long retirementEpoch)
        {
            RequirePending(request.RequestSha256(), retirementEpoch);
            if (_stage >= OwnerTrustTransitionStageV1.OldTrustRetired)
            {
                return;
            }
            OwnerTrustDurableTrustV1 currentTrust = _trust ??
                throw new InvalidOperationException();
            Require(currentTrust.TrustRootId == request.ExpectedCurrentTrustRootId);
            Require(currentTrust.TrustDocumentSha256 ==
                request.ExpectedCurrentTrustDocumentSha256);
            _retiredTrustRootIds.Add(currentTrust.TrustRootId);
            _trust = currentTrust with
            {
                Active = false,
                RetirementEpoch = retirementEpoch,
            };
            _stage = OwnerTrustTransitionStageV1.OldTrustRetired;
            Mutated();
        }

        public void DestroyCurrentKeyIfPresent(OwnerTrustExecutionRequestV1 request)
        {
            RequirePending(request.RequestSha256(), _retirementEpoch);
            if (_stage >= OwnerTrustTransitionStageV1.OldKeyDestroyed)
            {
                return;
            }
            if (_key is not null)
            {
                CryptographicOperations.ZeroMemory(_key.SubjectPublicKeyInfo);
                _key = null;
            }
            _environment = _environment with
            {
                KeyPresent = false,
                KeyMatchesTrust = false,
            };
            _stage = OwnerTrustTransitionStageV1.OldKeyDestroyed;
            Mutated();
        }

        public OwnerTrustDurableKeyV1 CreateNonExportableP256Key(
            OwnerTrustExecutionRequestV1 request,
            CngKeyCreationParameters exactPolicy)
        {
            RequirePending(request.RequestSha256(), _retirementEpoch);
            if (_stage >= OwnerTrustTransitionStageV1.NewKeyCreated && _key is not null)
            {
                return CloneKey(_key)!;
            }
            Require(exactPolicy.Provider?.Provider == OwnerTrustKeyPolicyV1.ProviderName);
            Require(exactPolicy.ExportPolicy == CngExportPolicies.None);
            Require(exactPolicy.KeyUsage == CngKeyUsages.Signing);
            Require(exactPolicy.KeyCreationOptions == CngKeyCreationOptions.None);
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] publicKey = key.ExportSubjectPublicKeyInfo();
            _key = new OwnerTrustDurableKeyV1(
                StrictJson.Sha256Hex(publicKey),
                publicKey);
            _environment = _environment with
            {
                KeyPresent = true,
                KeyMatchesTrust = false,
            };
            _stage = OwnerTrustTransitionStageV1.NewKeyCreated;
            Mutated();
            return CloneKey(_key)!;
        }

        public void WriteNewTrust(
            OwnerTrustExecutionRequestV1 request,
            OwnerTrustDurableKeyV1 key,
            byte[] canonicalTrustDocument,
            long retirementEpoch)
        {
            RequirePending(request.RequestSha256(), retirementEpoch);
            if (_stage >= OwnerTrustTransitionStageV1.NewTrustWritten)
            {
                return;
            }
            OwnerApprovalTrustRootV1 parsed =
                OwnerApprovalTrustRootV1.Parse(canonicalTrustDocument);
            Require(parsed.TrustRootId == request.NewTrustRootId);
            Require(parsed.VerificationKeyIdSha256 == key.VerificationKeyIdSha256);
            Require(!_retiredTrustRootIds.Contains(parsed.TrustRootId));
            _trust = new OwnerTrustDurableTrustV1(
                parsed.TrustRootId,
                parsed.VerificationKeyIdSha256,
                parsed.TrustDocumentSha256,
                request.RequestSha256(),
                retirementEpoch,
                Active: true);
            _environment = _environment with
            {
                TrustRootPresent = true,
                TrustRootValid = true,
                KeyMatchesTrust = true,
            };
            _stage = OwnerTrustTransitionStageV1.NewTrustWritten;
            Mutated();
        }

        public void CompleteTransition(
            OwnerTrustExecutionRequestV1 request,
            long retirementEpoch)
        {
            string requestSha256 = request.RequestSha256();
            if (_pendingRequestSha256 is null &&
                _lastCompletedRequestSha256 == requestSha256 &&
                _lastCompletedEpoch == retirementEpoch)
            {
                return;
            }
            RequirePending(requestSha256, retirementEpoch);
            Require(_stage == OwnerTrustTransitionStageV1.NewTrustWritten);
            _lastCompletedEpoch = retirementEpoch;
            _lastCompletedRequestSha256 = InjectDifferentCompletedRequest
                ? new string('e', 64)
                : requestSha256;
            _pendingRequestSha256 = null;
            _stage = OwnerTrustTransitionStageV1.Complete;
            if (InjectDifferentCompletedTrustRoot && _trust is not null)
            {
                _trust = _trust with
                {
                    TrustRootId = "e1111111-1111-4111-8111-111111111111",
                };
            }
            Mutated();
        }

        internal void RestoreOldTrustKeyAndLedgerWithoutRollingBackAnchor()
        {
            ThrowIfDisposed();
            ClearKey();
            _trust = CloneTrust(_originalTrust);
            _key = CloneKey(_originalKey);
            _retiredTrustRootIds.Clear();
            _lastCompletedEpoch = _originalLastCompletedEpoch;
            _lastCompletedRequestSha256 = null;
            _pendingRequestSha256 = null;
            _stage = OwnerTrustTransitionStageV1.Complete;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                ClearKey();
                if (_originalKey is not null)
                {
                    CryptographicOperations.ZeroMemory(
                        _originalKey.SubjectPublicKeyInfo);
                }
            }
        }

        private static OwnerTrustEnvironmentSnapshotV1 ReadyEnvironment(
            bool trustPresent,
            bool keyPresent) => new(
                InspectionComplete: true,
                Administrator: true,
                StorageSafe: true,
                Tpm20Present: true,
                PlatformCryptoProviderPresent: true,
                PlatformCryptoProviderP256Supported: true,
                RetirementAnchorReadSucceeded: true,
                RetirementAnchorSupported: true,
                TrustRootStateKnown: true,
                TrustRootPresent: trustPresent,
                TrustRootValid: trustPresent,
                KeyStateKnown: true,
                KeyPresent: keyPresent,
                KeyMatchesTrust: trustPresent && keyPresent,
                ActiveLeasePresent: false,
                ConsumedClaimPresent: false,
                ProductionRunRootPresent: false,
                AmbiguousResidue: false);

        private void RequirePending(string requestSha256, long retirementEpoch)
        {
            RequireLease();
            Require(_pendingRequestSha256 == requestSha256);
            Require(_retirementEpoch == retirementEpoch);
        }

        private void RequireLease()
        {
            ThrowIfDisposed();
            Require(_leaseHeld);
        }

        private void Mutated()
        {
            MutationCount++;
            if (CrashAfterMutation == MutationCount)
            {
                throw new InjectedOwnerTrustCrashException();
            }
        }

        private void ClearKey()
        {
            if (_key is not null)
            {
                CryptographicOperations.ZeroMemory(_key.SubjectPublicKeyInfo);
                _key = null;
            }
        }

        private void ThrowIfDisposed()
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                throw new ObjectDisposedException(nameof(FakeOwnerTrustMutationPort));
            }
        }

        private static OwnerTrustDurableTrustV1? CloneTrust(
            OwnerTrustDurableTrustV1? value) => value is null ? null : value with { };

        private static OwnerTrustDurableKeyV1? CloneKey(
            OwnerTrustDurableKeyV1? value) => value is null
                ? null
                : value with { SubjectPublicKeyInfo = value.SubjectPublicKeyInfo.ToArray() };

        private sealed class FakeMutationLease : IOwnerTrustMutationLeaseV1
        {
            private FakeOwnerTrustMutationPort? _owner;

            internal FakeMutationLease(FakeOwnerTrustMutationPort owner)
            {
                _owner = owner;
            }

            public void Dispose()
            {
                FakeOwnerTrustMutationPort? owner =
                    Interlocked.Exchange(ref _owner, null);
                if (owner is not null)
                {
                    owner._leaseHeld = false;
                }
            }
        }

        private sealed class FakeAdmissionLease : IOwnerTrustAdmissionLeaseV1
        {
            private FakeOwnerTrustMutationPort? _owner;

            internal FakeAdmissionLease(
                FakeOwnerTrustMutationPort owner,
                OwnerTrustMutationSnapshotV1 snapshot)
            {
                _owner = owner;
                Snapshot = snapshot;
            }

            public OwnerTrustMutationSnapshotV1 Snapshot { get; }

            public void Dispose()
            {
                FakeOwnerTrustMutationPort? owner =
                    Interlocked.Exchange(ref _owner, null);
                if (owner is not null)
                {
                    owner._leaseHeld = false;
                }
            }
        }
    }

    private sealed class InjectedOwnerTrustCrashException : Exception;
}
