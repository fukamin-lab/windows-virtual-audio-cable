using System.Reflection;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal static class ProductionProofWorkflowDriverSelfTests
{
    private const string TestRunId = "8f347eb3-1580-4477-88ab-7ac9f94c4c8e";

    private static readonly string[] FixedRollbackOrder =
    [
        "remove-root-device",
        "delete-driver-package",
        "remove-test-certificate",
        "remove-signed-assets",
        "restore-testsigning",
        "enable-secure-boot",
        "resume-bitlocker",
    ];

    private static readonly (string Forward, string Inverse)[] FixedMutationPairs =
    [
        ("create-test-certificate", "remove-test-certificate"),
        ("create-signed-assets", "remove-signed-assets"),
        ("suspend-bitlocker", "resume-bitlocker"),
        ("disable-secure-boot", "enable-secure-boot"),
        ("enable-testsigning", "restore-testsigning"),
        ("create-root-device", "remove-root-device"),
        ("install-driver-package", "delete-driver-package"),
    ];

    internal static bool Run()
    {
        try
        {
            ForwardPhaseTable();
            ForwardAssetInvariantTable();
            PrecedenceTable();
            RollbackTable();
            CrashAndNoRetryTable();
            FinalizationTable();
            FixedStopContractTable();
            ActionPostconditionTable();
            ExecutorSeamHasNoPayloadAuthority();
            Require(ProductionEphemeralProcessSafetyStateSelfTests.Run());
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void ForwardAssetInvariantTable()
    {
        ProductionProofWorkflowPhase[] ordinaryForwardPhases =
        [
            ProductionProofWorkflowPhase.CertificateStarted,
            ProductionProofWorkflowPhase.CertificateCompleted,
            ProductionProofWorkflowPhase.SignedAssetsStarted,
            ProductionProofWorkflowPhase.SignedAssetsCompleted,
            ProductionProofWorkflowPhase.SignedAssetsReceipt,
            ProductionProofWorkflowPhase.PreSecurityReadback,
            ProductionProofWorkflowPhase.BitLockerStarted,
            ProductionProofWorkflowPhase.BitLockerCompleted,
            ProductionProofWorkflowPhase.BitLockerSuspendedReadback,
            ProductionProofWorkflowPhase.SecureBootStarted,
            ProductionProofWorkflowPhase.SecureBootCompleted,
            ProductionProofWorkflowPhase.SecureBootOffReadback,
            ProductionProofWorkflowPhase.TestSigningStarted,
            ProductionProofWorkflowPhase.TestSigningCompleted,
            ProductionProofWorkflowPhase.TestSigningOnReadback,
            ProductionProofWorkflowPhase.InstallWindowStart,
        ];
        foreach (ProductionProofWorkflowPhase phase in ordinaryForwardPhases)
        {
            string? active = UncompletedMutationForPhase(phase.ToString());
            RecoverySnapshot valid = Snapshot(
                phase: phase.ToString(),
                active: active is null ? [] : [active]);
            RecoverySnapshot missingDigestKey = valid with
            {
                DigestKeyAssetPresent = false,
                DigestKeyAssetState = "absent",
            };
            Require(Select(missingDigestKey) ==
                ProductionProofWorkflowAction.RecordAssetInvariantAbort);
        }

        RecoverySnapshot beforeSigning = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.SignedAssetsStarted));
        Require(Select(beforeSigning with { SignedPackageAssetState = "staging" }) ==
            ProductionProofWorkflowAction.RecordAssetInvariantAbort);
        Require(Select(beforeSigning with { SignedPackageAssetState = "present" }) ==
            ProductionProofWorkflowAction.RecordAssetInvariantAbort);

        RecoverySnapshot signingCrash = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.SignedAssetsCompleted),
            active: ["create-signed-assets"]);
        Require(Select(signingCrash with { SignedPackageAssetState = "absent" }) ==
            ProductionProofWorkflowAction.ReconcileStartedSignedAssets);
        Require(Select(signingCrash with { SignedPackageAssetState = "staging" }) ==
            ProductionProofWorkflowAction.ReconcileStartedSignedAssets);
        Require(Select(signingCrash with { SignedPackageAssetState = "present" }) ==
            ProductionProofWorkflowAction.RecordAssetInvariantAbort);

        RecoverySnapshot signed = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.SignedAssetsReceipt));
        Require(Select(signed with { SignedPackageAssetState = "absent" }) ==
            ProductionProofWorkflowAction.RecordAssetInvariantAbort);
        Require(Select(signed with { SignedPackageAssetState = "delete-pending" }) ==
            ProductionProofWorkflowAction.RecordAssetInvariantAbort);

        RecoverySnapshot preInstall = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.InstallWindowStart));
        Require(Select(preInstall with
        {
            EndpointSelectorAssetPresent = true,
            EndpointSelectorAssetSha256 = Digest('f'),
        }) == ProductionProofWorkflowAction.RecordAssetInvariantAbort);

        RecoverySnapshot trial = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Trials),
            installWindowStarted: true,
            installWindowCompleted: true);
        Require(Select(trial) == ProductionProofWorkflowAction.RunOneTrial);
        Require(Select(trial with
        {
            EndpointSelectorAssetPresent = false,
            EndpointSelectorAssetSha256 = null,
        }) == ProductionProofWorkflowAction.RecordAssetInvariantAbort);
        Require(Select(trial with { JournalEndpointSelectorSha256 = null }) ==
            ProductionProofWorkflowAction.RecordAssetInvariantAbort);

        // Structural invalidity is still a fail-closed dispatch error, not a
        // writable asset-failure shortcut.
        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Trials))) ==
            ProductionProofWorkflowAction.FailClosed);
    }

    private static void ForwardPhaseTable()
    {
        Require(Enum.GetNames<ProductionProofWorkflowPhase>().SequenceEqual(
            Enum.GetNames<ForwardPhase>(),
            StringComparer.Ordinal));

        (ProductionProofWorkflowPhase Phase, string? Active, ProductionProofWorkflowAction Action)[]
            cases =
        [
            (ProductionProofWorkflowPhase.CertificateStarted, null,
                ProductionProofWorkflowAction.CreateTestCertificate),
            (ProductionProofWorkflowPhase.CertificateCompleted, "create-test-certificate",
                ProductionProofWorkflowAction.ReconcileStartedTestCertificate),
            (ProductionProofWorkflowPhase.SignedAssetsStarted, null,
                ProductionProofWorkflowAction.CreateSignedAssets),
            (ProductionProofWorkflowPhase.SignedAssetsCompleted, "create-signed-assets",
                ProductionProofWorkflowAction.ReconcileStartedSignedAssets),
            (ProductionProofWorkflowPhase.SignedAssetsReceipt, null,
                ProductionProofWorkflowAction.RecordSignedAssets),
            (ProductionProofWorkflowPhase.PreSecurityReadback, null,
                ProductionProofWorkflowAction.ReadPreSecurityBaseline),
            (ProductionProofWorkflowPhase.BitLockerStarted, null,
                ProductionProofWorkflowAction.SuspendBitLocker),
            (ProductionProofWorkflowPhase.BitLockerCompleted, "suspend-bitlocker",
                ProductionProofWorkflowAction.ReconcileStartedBitLockerSuspension),
            (ProductionProofWorkflowPhase.BitLockerSuspendedReadback, null,
                ProductionProofWorkflowAction.ReadBitLockerSuspended),
            (ProductionProofWorkflowPhase.SecureBootStarted, null,
                ProductionProofWorkflowAction.RequestSecureBootDisable),
            (ProductionProofWorkflowPhase.SecureBootCompleted, "disable-secure-boot",
                ProductionProofWorkflowAction.ReconcileStartedSecureBootDisable),
            (ProductionProofWorkflowPhase.SecureBootOffReadback, null,
                ProductionProofWorkflowAction.ReadSecureBootDisabled),
            (ProductionProofWorkflowPhase.TestSigningStarted, null,
                ProductionProofWorkflowAction.EnableTestSigning),
            (ProductionProofWorkflowPhase.TestSigningCompleted, "enable-testsigning",
                ProductionProofWorkflowAction.ReconcileStartedTestSigningEnable),
            (ProductionProofWorkflowPhase.TestSigningOnReadback, null,
                ProductionProofWorkflowAction.ReadTestSigningEnabled),
        ];

        foreach ((ProductionProofWorkflowPhase phase, string? active, ProductionProofWorkflowAction action)
                 in cases)
        {
            RecoverySnapshot snapshot = Snapshot(
                phase: phase.ToString(),
                active: active is null ? [] : [active]);
            Require(Select(snapshot) == action);
        }

        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.InstallWindowStart))) ==
            ProductionProofWorkflowAction.RunInstallWindow);
        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Trials),
            installWindowStarted: true,
            installWindowCompleted: true)) ==
            ProductionProofWorkflowAction.RunOneTrial);

        // Every protected internal install phase is process-local to the macro.
        // A top-level replay with a durable start is an interruption, while a
        // fabricated intermediate phase without that start fails closed.
        foreach (ProductionProofWorkflowPhase phase in new[]
                 {
                     ProductionProofWorkflowPhase.DeviceStarted,
                     ProductionProofWorkflowPhase.DeviceCompleted,
                     ProductionProofWorkflowPhase.PackageStarted,
                     ProductionProofWorkflowPhase.PackageCompleted,
                     ProductionProofWorkflowPhase.InstallSelector,
                     ProductionProofWorkflowPhase.ProbeOne,
                     ProductionProofWorkflowPhase.ProbeTwo,
                     ProductionProofWorkflowPhase.InstallWindowComplete,
                 })
        {
            Require(Select(Snapshot(
                phase: phase.ToString(),
                installWindowStarted: true)) ==
                ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort);
            Require(Select(Snapshot(phase: phase.ToString())) ==
                ProductionProofWorkflowAction.FailClosed);
        }

        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.InstallWindowStart),
            installWindowStarted: true)) ==
            ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort);
        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Trials))) ==
            ProductionProofWorkflowAction.FailClosed);
        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Trials),
            installWindowStarted: true)) ==
            ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort);
        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Trials),
            installWindowCompleted: true)) ==
            ProductionProofWorkflowAction.FailClosed);

        // A start phase may never execute a mutation already marked active, and
        // a completed/start-owned phase may never execute it a second time.
        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.CertificateStarted),
            active: ["create-test-certificate"])) ==
            ProductionProofWorkflowAction.FailClosed);
        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.CertificateCompleted))) ==
            ProductionProofWorkflowAction.FailClosed);
        Require(Select(Snapshot(phase: "FuturePhase")) ==
            ProductionProofWorkflowAction.FailClosed);
    }

    private static void PrecedenceTable()
    {
        RecoverySnapshot noisySealed = Snapshot(
            sealedRun: true,
            failure: true,
            aborted: true,
            required: ["bitlocker-on"],
            pendingAttempts: ["resume-bitlocker"],
            pendingOrder: ["resume-bitlocker"]);
        Require(Select(noisySealed) == ProductionProofWorkflowAction.End);

        (string Readback, ProductionProofWorkflowAction Action)[] requiredCases =
        [
            ("testsigning-restored",
                ProductionProofWorkflowAction.VerifyRequiredTestSigningRestoration),
            ("secure-boot-on",
                ProductionProofWorkflowAction.VerifyRequiredSecureBootRestoration),
            ("bitlocker-on",
                ProductionProofWorkflowAction.VerifyRequiredBitLockerRestoration),
        ];
        foreach ((string readback, ProductionProofWorkflowAction action) in requiredCases)
        {
            string inverse = InverseForReadback(readback);
            RecoverySnapshot requiredWins = Snapshot(
                phase: nameof(ProductionProofWorkflowPhase.Rollback),
                failure: true,
                required: [readback],
                active: [ForwardFor(inverse)],
                rollbackAttempted: [inverse]);
            Require(Select(requiredWins) == action);
        }

        RecoverySnapshot requiredBeatsPending = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            failure: true,
            required: ["testsigning-restored"],
            pendingAttempts: ["enable-secure-boot"],
            active: ["disable-secure-boot", "enable-testsigning"],
            rollbackAttempted: ["restore-testsigning"]);
        Require(Select(requiredBeatsPending) ==
            ProductionProofWorkflowAction.VerifyRequiredTestSigningRestoration);

        RecoverySnapshot pendingWins = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            failure: true,
            pendingAttempts: ["enable-secure-boot"],
            active: ["disable-secure-boot"]);
        Require(Select(pendingWins) ==
            ProductionProofWorkflowAction.ReconcilePendingSecureBootRollback);

        RecoverySnapshot firstFailure = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Trials),
            failure: true,
            trialIndex: 4,
            trialStep: 0);
        Require(Select(firstFailure) ==
            ProductionProofWorkflowAction.RecordFailureAbort);

        RecoverySnapshot alreadyAborted = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            failure: true,
            aborted: true,
            trialIndex: 4,
            active: ["create-root-device"],
            pendingOrder: ["remove-root-device"]);
        Require(Select(alreadyAborted) ==
            ProductionProofWorkflowAction.RollbackRootDevice);
    }

    private static void RollbackTable()
    {
        (string Inverse, ProductionProofWorkflowAction Action)[] rollback =
        [
            ("remove-root-device", ProductionProofWorkflowAction.RollbackRootDevice),
            ("delete-driver-package", ProductionProofWorkflowAction.RollbackDriverPackage),
            ("remove-test-certificate", ProductionProofWorkflowAction.RollbackCertificate),
            ("remove-signed-assets", ProductionProofWorkflowAction.RollbackSignedAssets),
            ("restore-testsigning", ProductionProofWorkflowAction.RollbackTestSigning),
            ("enable-secure-boot", ProductionProofWorkflowAction.RollbackSecureBoot),
            ("resume-bitlocker", ProductionProofWorkflowAction.RollbackBitLocker),
        ];
        foreach ((string inverse, ProductionProofWorkflowAction action) in rollback)
        {
            Require(Select(Snapshot(
                phase: nameof(ProductionProofWorkflowPhase.Rollback),
                active: [ForwardFor(inverse)],
                pendingOrder: [inverse])) == action);
        }

        RecoverySnapshot groupedSecurity = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            active: ["disable-secure-boot", "enable-testsigning"],
            pendingOrder: ["restore-testsigning", "enable-secure-boot"]);
        Require(Select(groupedSecurity) ==
            ProductionProofWorkflowAction.RollbackTestSigningAndSecureBoot);
        Require(Select(groupedSecurity with
        {
            PendingRollbackOrder = Array.AsReadOnly(new[] { "restore-testsigning" }),
        }) == ProductionProofWorkflowAction.FailClosed);
        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            failure: true,
            active: ["disable-secure-boot"],
            pendingAttempts: ["enable-secure-boot", "enable-secure-boot"])) ==
            ProductionProofWorkflowAction.FailClosed);

        (string Inverse, ProductionProofWorkflowAction Action)[] reconciliation =
        [
            ("remove-root-device",
                ProductionProofWorkflowAction.ReconcilePendingRootDeviceRollback),
            ("delete-driver-package",
                ProductionProofWorkflowAction.ReconcilePendingDriverPackageRollback),
            ("remove-test-certificate",
                ProductionProofWorkflowAction.ReconcilePendingCertificateRollback),
            ("remove-signed-assets",
                ProductionProofWorkflowAction.ReconcilePendingSignedAssetsRollback),
            ("restore-testsigning",
                ProductionProofWorkflowAction.ReconcilePendingTestSigningRollback),
            ("enable-secure-boot",
                ProductionProofWorkflowAction.ReconcilePendingSecureBootRollback),
            ("resume-bitlocker",
                ProductionProofWorkflowAction.ReconcilePendingBitLockerRollback),
        ];
        foreach ((string inverse, ProductionProofWorkflowAction action) in reconciliation)
        {
            Require(Select(Snapshot(
                phase: nameof(ProductionProofWorkflowPhase.Rollback),
                active: [ForwardFor(inverse)],
                pendingAttempts: [inverse])) == action);
        }

        // Exact rollback order is authoritative; the first inverse only is chosen.
        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            active: ["create-root-device", "install-driver-package"],
            pendingOrder: ["remove-root-device", "delete-driver-package"])) ==
            ProductionProofWorkflowAction.RollbackRootDevice);

        // Attempted-but-unresolved residue cannot be converted into restoration.
        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            failure: true,
            aborted: true,
            active: ["create-root-device"],
            rollbackAttempted: ["remove-root-device"])) ==
            ProductionProofWorkflowAction.FailClosed);
    }

    private static void CrashAndNoRetryTable()
    {
        RecoverySnapshot interruptedInstall = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.DeviceStarted),
            installWindowStarted: true);
        Require(Select(interruptedInstall) ==
            ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort);

        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Trials),
            trialIndex: 3,
            trialStep: 1,
            installWindowStarted: true,
            installWindowCompleted: true)) ==
            ProductionProofWorkflowAction.RecordInterruptedTrialAbort);
        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Trials),
            trialIndex: 3,
            trialStep: 2,
            installWindowStarted: true,
            installWindowCompleted: true)) ==
            ProductionProofWorkflowAction.RecordInterruptedTrialAbort);

        ProductionProofExecutionOutcome firstFailure =
            ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
        ProductionProofExecutionOutcome appendFailure =
            ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        Require(firstFailure.BlocksAutomaticRetry);
        Require(appendFailure.BlocksAutomaticRetry);
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RunOneTrial,
            firstFailure));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RunOneTrial,
            appendFailure));

        RecoverySnapshot trialBefore = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Trials),
            trialIndex: 3,
            installWindowStarted: true,
            installWindowCompleted: true);
        RecoverySnapshot failedTrial = trialBefore with
        {
            Phase = nameof(ProductionProofWorkflowPhase.Rollback),
            ForwardAllowed = false,
            RestorationRequired = true,
            FailureRecorded = true,
        };
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RunOneTrial,
            trialBefore,
            failedTrial,
            firstFailure));
        Require(Select(failedTrial) == ProductionProofWorkflowAction.RecordFailureAbort);
        Require(Select(failedTrial) != ProductionProofWorkflowAction.RunOneTrial);
        Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RunOneTrial,
            trialBefore,
            trialBefore with { TrialIndex = trialBefore.TrialIndex + 1 },
            firstFailure));

        (string Forward, string Inverse, ProductionProofWorkflowAction Action)[]
            ordinaryAmbiguities =
        [
            ("create-root-device", "remove-root-device",
                ProductionProofWorkflowAction.ReconcilePendingRootDeviceRollback),
            ("install-driver-package", "delete-driver-package",
                ProductionProofWorkflowAction.ReconcilePendingDriverPackageRollback),
            ("create-test-certificate", "remove-test-certificate",
                ProductionProofWorkflowAction.ReconcilePendingCertificateRollback),
            ("create-signed-assets", "remove-signed-assets",
                ProductionProofWorkflowAction.ReconcilePendingSignedAssetsRollback),
        ];
        foreach ((string forward, string inverse, ProductionProofWorkflowAction action)
                 in ordinaryAmbiguities)
        {
            RecoverySnapshot before = Snapshot(
                phase: nameof(ProductionProofWorkflowPhase.Rollback),
                active: [forward],
                pendingAttempts: [inverse],
                selectors: [forward]);
            Require(Select(before) == action);

            RecoveryMutationSnapshot[] mutations = before.Mutations.ToArray();
            int index = Array.FindIndex(
                mutations,
                mutation => string.Equals(
                    mutation.ForwardId,
                    forward,
                    StringComparison.Ordinal));
            mutations[index] = mutations[index] with { RollbackAttemptPending = false };
            RecoverySnapshot after = before with
            {
                FailureRecorded = true,
                PendingRollbackInverse = null,
                PendingRollbackAttempts = Array.AsReadOnly(Array.Empty<string>()),
                Mutations = Array.AsReadOnly(mutations),
            };
            Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                action,
                before,
                after,
                firstFailure));
            Require(Select(after) == ProductionProofWorkflowAction.RecordFailureAbort);
            Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                action,
                before,
                after with { ActiveMutationIds = Array.AsReadOnly(Array.Empty<string>()) },
                firstFailure));
            Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                action,
                before,
                after with { TrialIndex = 1 },
                firstFailure));
        }
    }

    private static void FinalizationTable()
    {
        RecoverySnapshot readyForFinal = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            trialIndex: TrialMatrix.All.Count,
            installWindowStarted: true,
            installWindowCompleted: true);
        Require(Select(readyForFinal) ==
            ProductionProofWorkflowAction.RecordFinalRestoration);

        RecoverySnapshot restored = readyForFinal with
        {
            FinalRestorationRecorded = true,
            RestorationRequired = false,
            EndpointSelectorAssetPresent = false,
            EndpointSelectorAssetSha256 = null,
        };
        Require(Select(restored) == ProductionProofWorkflowAction.RecordReceiptIndex);
        Require(Select(restored with { ReceiptIndexRecorded = true }) ==
            ProductionProofWorkflowAction.Seal);

        RecoverySnapshot aborted = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            failure: true,
            aborted: true,
            finalRestoration: true);
        Require(Select(aborted) == ProductionProofWorkflowAction.Seal);

        Require(Select(Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            finalRestoration: true,
            trialIndex: 2)) == ProductionProofWorkflowAction.FailClosed);
    }

    private static void FixedStopContractTable()
    {
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RequestSecureBootDisable,
            ProductionProofExecutionOutcome.PhysicalActionRequired()));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RollbackSecureBoot,
            ProductionProofExecutionOutcome.PhysicalActionRequired()));
        Require(!ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RollbackSecureBoot,
            ProductionProofExecutionOutcome.RebootRequired()));

        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.EnableTestSigning,
            ProductionProofExecutionOutcome.RebootRequired()));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RollbackTestSigning,
            ProductionProofExecutionOutcome.RebootRequired()));
        Require(!ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RollbackTestSigning,
            ProductionProofExecutionOutcome.PhysicalActionRequired()));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RollbackTestSigningAndSecureBoot,
            ProductionProofExecutionOutcome.PhysicalActionRequired()));
        Require(!ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RollbackTestSigningAndSecureBoot,
            ProductionProofExecutionOutcome.RebootRequired()));

        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.ReconcileStartedSecureBootDisable,
            ProductionProofExecutionOutcome.PhysicalActionRequired()));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.ReconcileStartedSecureBootDisable,
            ProductionProofExecutionOutcome.StepCompleted()));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.VerifyRequiredSecureBootRestoration,
            ProductionProofExecutionOutcome.PhysicalActionRequired()));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.VerifyRequiredSecureBootRestoration,
            ProductionProofExecutionOutcome.StepCompleted()));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.ReconcileStartedTestSigningEnable,
            ProductionProofExecutionOutcome.RebootRequired()));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.ReconcileStartedTestSigningEnable,
            ProductionProofExecutionOutcome.StepCompleted()));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.VerifyRequiredTestSigningRestoration,
            ProductionProofExecutionOutcome.RebootRequired()));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.VerifyRequiredTestSigningRestoration,
            ProductionProofExecutionOutcome.StepCompleted()));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.ReconcilePendingSecureBootRollback,
            ProductionProofExecutionOutcome.StepCompleted()));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.ReconcilePendingTestSigningRollback,
            ProductionProofExecutionOutcome.StepCompleted()));
        Require(ProofOperatorService.RequiresExternalStop(
            ProductionProofAdvanceStop.PhysicalActionRequired));
        Require(ProofOperatorService.RequiresExternalStop(
            ProductionProofAdvanceStop.RebootRequired));
        Require(!ProofOperatorService.RequiresExternalStop(
            ProductionProofAdvanceStop.StepBoundary));

        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RunInstallWindow,
            ProductionProofExecutionOutcome.StepCompleted()));
        Require(!ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RunInstallWindow,
            ProductionProofExecutionOutcome.TrialCompleted()));

        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RunOneTrial,
            ProductionProofExecutionOutcome.TrialCompleted()));
        Require(!ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RunOneTrial,
            ProductionProofExecutionOutcome.StepCompleted()));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.ReadPreSecurityBaseline,
            ProductionProofExecutionOutcome.StepCompleted()));
        Require(ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RecordAssetInvariantAbort,
            ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed)));
        Require(!ProductionProofWorkflowDispatch.IsOutcomeAllowed(
            ProductionProofWorkflowAction.RecordAssetInvariantAbort,
            ProductionProofExecutionOutcome.StepCompleted()));
    }

    private static void ActionPostconditionTable()
    {
        ProductionProofExecutionOutcome step =
            ProductionProofExecutionOutcome.StepCompleted();
        ProductionProofExecutionOutcome physical =
            ProductionProofExecutionOutcome.PhysicalActionRequired();

        RecoverySnapshot certificateBefore = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.CertificateStarted));
        RecoverySnapshot certificateAfter = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.SignedAssetsStarted),
            active: ["create-test-certificate"]);
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.CreateTestCertificate,
            certificateBefore,
            certificateAfter,
            step));
        Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.CreateTestCertificate,
            certificateBefore,
            certificateAfter with
            {
                Phase = nameof(ProductionProofWorkflowPhase.CertificateCompleted),
            },
            step));
        Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.CreateTestCertificate,
            certificateBefore,
            certificateAfter with
            {
                DigestKeyAssetPresent = false,
                DigestKeyAssetState = "absent",
            },
            step));
        RecoveryMutationSnapshot[] unrelatedMutationDrift = certificateAfter.Mutations.ToArray();
        unrelatedMutationDrift[^1] = unrelatedMutationDrift[^1] with
        {
            SelectorPresent = true,
            SelectorSha256 = Digest('9'),
        };
        Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.CreateTestCertificate,
            certificateBefore,
            certificateAfter with
            {
                Mutations = Array.AsReadOnly(unrelatedMutationDrift),
            },
            step));

        RecoverySnapshot signedBefore = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.SignedAssetsStarted),
            active: ["create-test-certificate"]);
        RecoverySnapshot signedAfter = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.SignedAssetsReceipt),
            active: ["create-test-certificate", "create-signed-assets"]);
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.CreateSignedAssets,
            signedBefore,
            signedAfter,
            step));
        RecoverySnapshot signedCrash = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.SignedAssetsCompleted),
            active: ["create-test-certificate", "create-signed-assets"]);
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.ReconcileStartedSignedAssets,
            signedCrash,
            signedAfter,
            step));

        RecoverySnapshot bitLockerBefore = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.BitLockerStarted),
            active: ["create-test-certificate", "create-signed-assets"]);
        RecoverySnapshot bitLockerAfter = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.BitLockerSuspendedReadback),
            active:
            [
                "create-test-certificate",
                "create-signed-assets",
                "suspend-bitlocker",
            ]);
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.SuspendBitLocker,
            bitLockerBefore,
            bitLockerAfter,
            step));

        RecoverySnapshot secureBootBefore = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.SecureBootStarted),
            active:
            [
                "create-test-certificate",
                "create-signed-assets",
                "suspend-bitlocker",
            ]);
        RecoverySnapshot secureBootBoundary = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.SecureBootCompleted),
            active:
            [
                "create-test-certificate",
                "create-signed-assets",
                "suspend-bitlocker",
                "disable-secure-boot",
            ]);
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RequestSecureBootDisable,
            secureBootBefore,
            secureBootBoundary,
            physical));
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.ReconcileStartedSecureBootDisable,
            secureBootBoundary,
            secureBootBoundary,
            physical));
        Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.ReconcileStartedSecureBootDisable,
            secureBootBoundary,
            secureBootBoundary with { TrialIndex = 1 },
            physical));
        RecoverySnapshot secureBootAfter = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.SecureBootOffReadback),
            active:
            [
                "create-test-certificate",
                "create-signed-assets",
                "suspend-bitlocker",
                "disable-secure-boot",
            ]);
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.ReconcileStartedSecureBootDisable,
            secureBootBoundary,
            secureBootAfter,
            step));
        Require(ProofOperatorService.SnapshotAwaitsExternalAction(secureBootBoundary));

        RecoverySnapshot testSigningBefore = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.TestSigningStarted),
            active:
            [
                "create-test-certificate",
                "create-signed-assets",
                "suspend-bitlocker",
                "disable-secure-boot",
            ]);
        RecoverySnapshot testSigningBoundary = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.TestSigningCompleted),
            active:
            [
                "create-test-certificate",
                "create-signed-assets",
                "suspend-bitlocker",
                "disable-secure-boot",
                "enable-testsigning",
            ]);
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.EnableTestSigning,
            testSigningBefore,
            testSigningBoundary,
            ProductionProofExecutionOutcome.RebootRequired()));
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.ReconcileStartedTestSigningEnable,
            testSigningBoundary,
            testSigningBoundary,
            ProductionProofExecutionOutcome.RebootRequired()));
        RecoverySnapshot testSigningAfter = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.TestSigningOnReadback),
            active:
            [
                "create-test-certificate",
                "create-signed-assets",
                "suspend-bitlocker",
                "disable-secure-boot",
                "enable-testsigning",
            ]);
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.ReconcileStartedTestSigningEnable,
            testSigningBoundary,
            testSigningAfter,
            step));
        Require(ProofOperatorService.SnapshotAwaitsExternalAction(testSigningBoundary));

        string[] preInstallActive =
        [
            "create-test-certificate",
            "create-signed-assets",
            "suspend-bitlocker",
            "disable-secure-boot",
            "enable-testsigning",
        ];
        RecoverySnapshot installBefore = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.InstallWindowStart),
            active: preInstallActive);
        RecoverySnapshot installAfter = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Trials),
            installWindowStarted: true,
            installWindowCompleted: true,
            active:
            [
                .. preInstallActive,
                "create-root-device",
                "install-driver-package",
            ]) with
        {
            EndpointSelectorAssetPresent = true,
            EndpointSelectorAssetSha256 = Digest('f'),
            JournalEndpointSelectorSha256 = Digest('1'),
        };
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RunInstallWindow,
            installBefore,
            installAfter,
            step));
        Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RunInstallWindow,
            installBefore,
            installAfter with { InstallWindowCompleted = false },
            step));
        Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RunInstallWindow,
            installBefore,
            installAfter with
            {
                ActiveMutationIds = Array.AsReadOnly(preInstallActive),
            },
            step));

        RecoverySnapshot groupedBefore = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            active: ["disable-secure-boot", "enable-testsigning"],
            pendingOrder: ["restore-testsigning", "enable-secure-boot"]);
        RecoverySnapshot groupedAfter = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            active: ["disable-secure-boot", "enable-testsigning"],
            required: ["testsigning-restored"],
            pendingAttempts: ["enable-secure-boot"],
            rollbackAttempted: ["restore-testsigning"]);
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RollbackTestSigningAndSecureBoot,
            groupedBefore,
            groupedAfter,
            physical));
        Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RollbackTestSigningAndSecureBoot,
            groupedBefore,
            groupedAfter with
            {
                PendingRollbackInverse = null,
                PendingRollbackAttempts = Array.AsReadOnly(
                    Array.Empty<string>()),
            },
            physical));
        RecoverySnapshot ambiguousGroupedAfter = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            active: ["disable-secure-boot", "enable-testsigning"],
            pendingAttempts: ["restore-testsigning", "enable-secure-boot"]);
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.ReconcilePendingTestSigningRollback,
            ambiguousGroupedAfter,
            ambiguousGroupedAfter,
            ProductionProofExecutionOutcome.RebootRequired()));
        Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.ReconcilePendingTestSigningRollback,
            ambiguousGroupedAfter,
            ambiguousGroupedAfter with { TrialIndex = 1 },
            ProductionProofExecutionOutcome.RebootRequired()));

        RecoverySnapshot standaloneSecureBootBefore = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            active: ["disable-secure-boot"],
            pendingOrder: ["enable-secure-boot"]);
        RecoverySnapshot secureBootRequested = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            active: ["disable-secure-boot"],
            pendingAttempts: ["enable-secure-boot"]);
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RollbackSecureBoot,
            standaloneSecureBootBefore,
            secureBootRequested,
            physical));

        RecoverySnapshot pendingSecureBootRollback = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Rollback),
            active: ["disable-secure-boot"],
            pendingAttempts: ["enable-secure-boot"]);
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.ReconcilePendingSecureBootRollback,
            pendingSecureBootRollback,
            pendingSecureBootRollback,
            physical));
        Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.ReconcilePendingSecureBootRollback,
            pendingSecureBootRollback,
            pendingSecureBootRollback with { TrialIndex = 1 },
            physical));

        (string Readback, string Forward, ProductionProofWorkflowAction Action)[]
            readbacks =
        [
            ("testsigning-restored", "enable-testsigning",
                ProductionProofWorkflowAction.VerifyRequiredTestSigningRestoration),
            ("secure-boot-on", "disable-secure-boot",
                ProductionProofWorkflowAction.VerifyRequiredSecureBootRestoration),
            ("bitlocker-on", "suspend-bitlocker",
                ProductionProofWorkflowAction.VerifyRequiredBitLockerRestoration),
        ];
        foreach ((string readback, string forward, ProductionProofWorkflowAction action)
                 in readbacks)
        {
            RecoverySnapshot before = Snapshot(
                phase: nameof(ProductionProofWorkflowPhase.Rollback),
                failure: true,
                aborted: true,
                required: [readback],
                active: [forward],
                rollbackAttempted: [InverseForReadback(readback)]);
            RecoverySnapshot after = Snapshot(
                phase: nameof(ProductionProofWorkflowPhase.Rollback),
                failure: true,
                aborted: true,
                rollbackAttempted: [InverseForReadback(readback)],
                selectors: [forward]);
            Require(ProofOperatorService.SnapshotAwaitsExternalAction(before) ==
                (readback is "testsigning-restored" or "secure-boot-on"));
            if (readback == "testsigning-restored")
            {
                Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                    action,
                    before,
                    before,
                    ProductionProofExecutionOutcome.RebootRequired()));
            }
            else if (readback == "secure-boot-on")
            {
                Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                    action,
                    before,
                    before,
                    ProductionProofExecutionOutcome.PhysicalActionRequired()));
            }
            Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                action,
                before,
                after,
                step));
        }

        RecoverySnapshot interruptedBefore = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.ProbeOne),
            installWindowStarted: true,
            active: ["create-root-device", "install-driver-package"]);
        RecoverySnapshot interruptedAfter = interruptedBefore with
        {
            Phase = nameof(ProductionProofWorkflowPhase.Rollback),
            ForwardAllowed = false,
            RestorationRequired = true,
            Aborted = true,
        };
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort,
            interruptedBefore,
            interruptedAfter,
            ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed)));
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort,
            interruptedBefore,
            interruptedAfter,
            ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable)));

        RecoverySnapshot recordedFailureBefore = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Trials),
            failure: true,
            trialIndex: 4,
            installWindowStarted: true,
            installWindowCompleted: true);
        RecoverySnapshot recordedFailureAfter = recordedFailureBefore with
        {
            Phase = nameof(ProductionProofWorkflowPhase.Rollback),
            ForwardAllowed = false,
            RestorationRequired = true,
            Aborted = true,
        };
        Require(Select(recordedFailureBefore) ==
            ProductionProofWorkflowAction.RecordFailureAbort);
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RecordFailureAbort,
            recordedFailureBefore,
            recordedFailureAfter,
            ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed)));

        RecoverySnapshot interruptedTrialBefore = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.Trials),
            trialIndex: 4,
            trialStep: 1,
            installWindowStarted: true,
            installWindowCompleted: true);
        RecoverySnapshot interruptedTrialAfter = interruptedTrialBefore with
        {
            Phase = nameof(ProductionProofWorkflowPhase.Rollback),
            ForwardAllowed = false,
            RestorationRequired = true,
            Aborted = true,
        };
        Require(Select(interruptedTrialBefore) ==
            ProductionProofWorkflowAction.RecordInterruptedTrialAbort);
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RecordInterruptedTrialAbort,
            interruptedTrialBefore,
            interruptedTrialAfter,
            ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable)));

        RecoverySnapshot mismatchedAbortBefore = Snapshot();
        RecoverySnapshot mismatchedAbortAfter = mismatchedAbortBefore with
        {
            Phase = nameof(ProductionProofWorkflowPhase.Rollback),
            ForwardAllowed = false,
            RestorationRequired = true,
            Aborted = true,
        };
        Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RecordInterruptedTrialAbort,
            mismatchedAbortBefore,
            mismatchedAbortAfter,
            ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable)));

        RecoverySnapshot assetAbortBefore = Snapshot(
            phase: nameof(ProductionProofWorkflowPhase.CertificateStarted)) with
        {
            DigestKeyAssetPresent = false,
            DigestKeyAssetState = "absent",
        };
        RecoverySnapshot assetAbortAfter = assetAbortBefore with
        {
            Phase = nameof(ProductionProofWorkflowPhase.Rollback),
            ForwardAllowed = false,
            RestorationRequired = true,
            Aborted = true,
        };
        Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
            ProductionProofWorkflowAction.RecordAssetInvariantAbort,
            assetAbortBefore,
            assetAbortAfter,
            ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed)));

        (ProductionProofWorkflowPhase Phase, string Forward)[] partialAssetFailures =
        [
            (ProductionProofWorkflowPhase.CertificateCompleted,
                "create-test-certificate"),
            (ProductionProofWorkflowPhase.SignedAssetsCompleted,
                "create-signed-assets"),
            (ProductionProofWorkflowPhase.BitLockerCompleted,
                "suspend-bitlocker"),
            (ProductionProofWorkflowPhase.SecureBootCompleted,
                "disable-secure-boot"),
            (ProductionProofWorkflowPhase.TestSigningCompleted,
                "enable-testsigning"),
        ];
        foreach ((ProductionProofWorkflowPhase phase, string forward) in partialAssetFailures)
        {
            RecoverySnapshot partialBefore = Snapshot(
                phase: phase.ToString(),
                active: [forward]) with
            {
                DigestKeyAssetPresent = false,
                DigestKeyAssetState = "absent",
            };
            RecoveryMutationSnapshot[] completed = partialBefore.Mutations
                .Select(mutation => string.Equals(
                    mutation.ForwardId,
                    forward,
                    StringComparison.Ordinal)
                        ? mutation with
                        {
                            SelectorPresent = true,
                            SelectorSha256 = Digest('8'),
                        }
                        : mutation)
                .ToArray();
            RecoverySnapshot partialAfter = partialBefore with
            {
                Phase = nameof(ProductionProofWorkflowPhase.Rollback),
                ForwardAllowed = false,
                RestorationRequired = true,
                FailureRecorded = true,
                Mutations = Array.AsReadOnly(completed),
            };
            Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                ProductionProofWorkflowAction.RecordAssetInvariantAbort,
                partialBefore,
                partialAfter,
                ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed)));

            RecoverySnapshot unsafeDirectAbort = partialBefore with
            {
                Phase = nameof(ProductionProofWorkflowPhase.Rollback),
                ForwardAllowed = false,
                RestorationRequired = true,
                Aborted = true,
            };
            Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                ProductionProofWorkflowAction.RecordAssetInvariantAbort,
                partialBefore,
                unsafeDirectAbort,
                ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed)));

            RecoveryMutationSnapshot[] activeCleared = completed.ToArray();
            int ownedIndex = Array.FindIndex(
                activeCleared,
                mutation => string.Equals(
                    mutation.ForwardId,
                    forward,
                    StringComparison.Ordinal));
            activeCleared[ownedIndex] = activeCleared[ownedIndex] with
            {
                Active = false,
            };
            Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                ProductionProofWorkflowAction.RecordAssetInvariantAbort,
                partialBefore,
                partialAfter with
                {
                    ActiveMutationIds = Array.AsReadOnly(Array.Empty<string>()),
                    PendingRollbackOrder = Array.AsReadOnly(Array.Empty<string>()),
                    Mutations = Array.AsReadOnly(activeCleared),
                },
                ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed)));

            RecoveryMutationSnapshot[] rollbackStarted = completed.ToArray();
            rollbackStarted[ownedIndex] = rollbackStarted[ownedIndex] with
            {
                RollbackAttempted = true,
                RollbackAttemptPending = true,
            };
            Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                ProductionProofWorkflowAction.RecordAssetInvariantAbort,
                partialBefore,
                partialAfter with
                {
                    PendingRollbackInverse = InverseFor(forward),
                    PendingRollbackAttempts = Array.AsReadOnly(
                        new[] { InverseFor(forward) }),
                    PendingRollbackOrder = Array.AsReadOnly(Array.Empty<string>()),
                    Mutations = Array.AsReadOnly(rollbackStarted),
                },
                ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed)));

            Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                ProductionProofWorkflowAction.RecordAssetInvariantAbort,
                partialBefore,
                partialAfter with
                {
                    RequiredSecurityReadback = "bitlocker-on",
                    RequiredSecurityReadbacks = Array.AsReadOnly(
                        new[] { "bitlocker-on" }),
                },
                ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed)));
            Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                ProductionProofWorkflowAction.RecordAssetInvariantAbort,
                partialBefore,
                partialAfter with { TrialIndex = partialAfter.TrialIndex + 1 },
                ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed)));
            if (phase == ProductionProofWorkflowPhase.SignedAssetsCompleted)
            {
                Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                    ProductionProofWorkflowAction.RecordAssetInvariantAbort,
                    partialBefore,
                    partialAfter with { SignedPackageAssetState = "absent" },
                    ProductionProofExecutionOutcome.FirstFailure(
                        OperatorReason.EvidenceGateFailed)));
            }

            RecoveryMutationSnapshot[] unrelated = completed.ToArray();
            int unrelatedIndex = Array.FindIndex(
                unrelated,
                mutation => !string.Equals(
                    mutation.ForwardId,
                    forward,
                    StringComparison.Ordinal));
            unrelated[unrelatedIndex] = unrelated[unrelatedIndex] with
            {
                SelectorPresent = true,
                SelectorSha256 = Digest('9'),
            };
            Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                ProductionProofWorkflowAction.RecordAssetInvariantAbort,
                partialBefore,
                partialAfter with { Mutations = Array.AsReadOnly(unrelated) },
                ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed)));
        }
    }

    private static void ExecutorSeamHasNoPayloadAuthority()
    {
        MethodInfo method = typeof(IProductionProofStepExecutor).GetMethod(
            nameof(IProductionProofStepExecutor.ExecuteAsync)) ??
            throw new InvalidOperationException();
        Type[] parameters = method.GetParameters().Select(static value => value.ParameterType).ToArray();
        Require(parameters.SequenceEqual(new[]
        {
            typeof(ReceiptOperatorFacade),
            typeof(ProductionProofWorkflowAction),
            typeof(CancellationToken),
        }));
        Require(method.ReturnType == typeof(ValueTask<ProductionProofExecutionOutcome>));
        Require(!parameters.Contains(typeof(RecoverySnapshot)));
        Require(!parameters.Contains(typeof(string)));
        Require(!parameters.Contains(typeof(System.Text.Json.JsonElement)));
    }

    private static ProductionProofWorkflowAction Select(RecoverySnapshot snapshot) =>
        ProductionProofWorkflowDispatch.Select(snapshot).Action;

    private static RecoverySnapshot Snapshot(
        string phase = nameof(ProductionProofWorkflowPhase.CertificateStarted),
        bool forwardAllowed = true,
        bool failure = false,
        bool aborted = false,
        bool sealedRun = false,
        bool finalRestoration = false,
        bool receiptIndex = false,
        int trialIndex = 0,
        int trialStep = 0,
        bool installWindowStarted = false,
        bool installWindowCompleted = false,
        IReadOnlyList<string>? required = null,
        IReadOnlyList<string>? pendingAttempts = null,
        IReadOnlyList<string>? active = null,
        IReadOnlyList<string>? pendingOrder = null,
        IReadOnlyList<string>? selectors = null,
        IReadOnlyList<string>? rollbackAttempted = null)
    {
        required ??= [];
        pendingAttempts ??= [];
        active ??= [];
        rollbackAttempted ??= [];
        HashSet<string> attempted = rollbackAttempted
            .Concat(pendingAttempts)
            .ToHashSet(StringComparer.Ordinal);
        selectors ??= PhaseOwnsUncompletedMutation(phase)
            ? active.Where(forward => !string.Equals(
                forward,
                UncompletedMutationForPhase(phase),
                StringComparison.Ordinal)).ToArray()
            : active;
        pendingOrder ??= FixedRollbackOrder
            .Where(inverse =>
                active.Contains(ForwardFor(inverse), StringComparer.Ordinal) &&
                !attempted.Contains(inverse))
            .ToArray();
        RecoveryMutationSnapshot[] mutations = FixedMutationPairs
            .Select((pair, index) => new RecoveryMutationSnapshot(
                pair.Forward,
                pair.Inverse,
                Active: active.Contains(pair.Forward, StringComparer.Ordinal),
                SelectorPresent: selectors.Contains(pair.Forward, StringComparer.Ordinal),
                SelectorSha256: selectors.Contains(pair.Forward, StringComparer.Ordinal)
                    ? Digest((char)('2' + index))
                    : null,
                RollbackAttempted: attempted.Contains(pair.Inverse),
                RollbackAttemptPending: pendingAttempts.Contains(
                    pair.Inverse,
                    StringComparer.Ordinal)))
            .ToArray();
        bool rollbackPhase = phase == nameof(ProductionProofWorkflowPhase.Rollback);
        bool digestKeyPresent = !rollbackPhase && !sealedRun && !finalRestoration;
        bool endpointSelectorPresent =
            phase == nameof(ProductionProofWorkflowPhase.Trials) &&
            installWindowCompleted;
        string signedPackageState = phase switch
        {
            nameof(ProductionProofWorkflowPhase.CertificateStarted) or
            nameof(ProductionProofWorkflowPhase.CertificateCompleted) or
            nameof(ProductionProofWorkflowPhase.SignedAssetsStarted) => "absent",
            nameof(ProductionProofWorkflowPhase.SignedAssetsCompleted) => "staging",
            nameof(ProductionProofWorkflowPhase.Rollback) => active.Contains(
                "create-signed-assets",
                StringComparer.Ordinal)
                    ? "present"
                    : "absent",
            _ => "present",
        };
        return new RecoverySnapshot(
            TestRunId,
            phase,
            forwardAllowed && !failure && !aborted && phase !=
                nameof(ProductionProofWorkflowPhase.Rollback),
            RestorationRequired: !sealedRun && !finalRestoration &&
                (active.Count != 0 || failure || aborted || phase ==
                    nameof(ProductionProofWorkflowPhase.Rollback)),
            aborted,
            failure,
            finalRestoration,
            receiptIndex,
            sealedRun,
            SealPassed: sealedRun && !failure && !aborted,
            trialIndex,
            trialStep,
            DigestKeyAssetPresent: digestKeyPresent,
            DigestKeyAssetState: digestKeyPresent ? "present" : "absent",
            EndpointSelectorAssetPresent: endpointSelectorPresent,
            EndpointSelectorAssetSha256: endpointSelectorPresent ? Digest('f') : null,
            JournalEndpointSelectorSha256: endpointSelectorPresent ? Digest('1') : null,
            SignedPackageAssetState: signedPackageState,
            RequiredSecurityReadback: required.FirstOrDefault(),
            PendingRollbackInverse: pendingAttempts.FirstOrDefault(),
            RequiredSecurityReadbacks: Array.AsReadOnly(required.ToArray()),
            PendingRollbackAttempts: Array.AsReadOnly(pendingAttempts.ToArray()),
            InstallWindowStarted: installWindowStarted,
            installWindowCompleted,
            ApprovedPinSetSha256: Digest('a'),
            ProofPlanSha256: Digest('b'),
            PreflightEvidenceSha256: Digest('c'),
            BaselineSha256: Digest('d'),
            InitialResidueSha256: Digest('e'),
            ActiveMutationIds: Array.AsReadOnly(active.ToArray()),
            FixedRollbackOrder: Array.AsReadOnly(FixedRollbackOrder.ToArray()),
            PendingRollbackOrder: Array.AsReadOnly(pendingOrder.ToArray()),
            Mutations: Array.AsReadOnly(mutations),
            TestSigningOnReadbackSha256: null,
            InstallObserverRunSetId: null);
    }

    private static bool PhaseOwnsUncompletedMutation(string phase) =>
        phase is nameof(ProductionProofWorkflowPhase.CertificateCompleted) or
            nameof(ProductionProofWorkflowPhase.SignedAssetsCompleted) or
            nameof(ProductionProofWorkflowPhase.BitLockerCompleted) or
            nameof(ProductionProofWorkflowPhase.SecureBootCompleted) or
            nameof(ProductionProofWorkflowPhase.TestSigningCompleted) or
            nameof(ProductionProofWorkflowPhase.DeviceCompleted) or
            nameof(ProductionProofWorkflowPhase.PackageCompleted);

    private static string? UncompletedMutationForPhase(string phase) => phase switch
    {
        nameof(ProductionProofWorkflowPhase.CertificateCompleted) =>
            "create-test-certificate",
        nameof(ProductionProofWorkflowPhase.SignedAssetsCompleted) =>
            "create-signed-assets",
        nameof(ProductionProofWorkflowPhase.BitLockerCompleted) => "suspend-bitlocker",
        nameof(ProductionProofWorkflowPhase.SecureBootCompleted) => "disable-secure-boot",
        nameof(ProductionProofWorkflowPhase.TestSigningCompleted) => "enable-testsigning",
        nameof(ProductionProofWorkflowPhase.DeviceCompleted) => "create-root-device",
        nameof(ProductionProofWorkflowPhase.PackageCompleted) => "install-driver-package",
        _ => null,
    };

    private static string ForwardFor(string inverse) => inverse switch
    {
        "remove-root-device" => "create-root-device",
        "delete-driver-package" => "install-driver-package",
        "remove-test-certificate" => "create-test-certificate",
        "remove-signed-assets" => "create-signed-assets",
        "restore-testsigning" => "enable-testsigning",
        "enable-secure-boot" => "disable-secure-boot",
        "resume-bitlocker" => "suspend-bitlocker",
        _ => throw new InvalidOperationException(),
    };

    private static string InverseFor(string forward) => FixedMutationPairs.Single(
        pair => string.Equals(pair.Forward, forward, StringComparison.Ordinal)).Inverse;

    private static string InverseForReadback(string readback) => readback switch
    {
        "testsigning-restored" => "restore-testsigning",
        "secure-boot-on" => "enable-secure-boot",
        "bitlocker-on" => "resume-bitlocker",
        _ => throw new InvalidOperationException(),
    };

    private static string Digest(char value) => new(value, 64);

    private static void Require(bool value)
    {
        if (!value)
        {
            throw new InvalidOperationException();
        }
    }
}
