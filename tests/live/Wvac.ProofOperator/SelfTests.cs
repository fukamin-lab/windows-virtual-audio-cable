using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal static class SelfTests
{
    private const string TestRunId = "e5075e8b-e606-4f56-9c92-1d879cf36910";

    internal static bool Run(
        IProofWorkflowDriver productionWorkflowDriver,
        IEphemeralProcessSafetyReader productionProcessSafetyReader)
    {
        try
        {
            FutureTpmNvRecoveryProtocolV2SelfTests.Run();
            FixedTpmNvRetirementAnchorV1SelfTests.Run();
            DisposableTpmNvProbeV1SelfTests.Run();
            DisposableTpmNvProbeExecutionHostV1SelfTests.Run();
            OwnerTrustAdministrationV1SelfTests.Run();
            ProductionWiringGuardTests(
                productionWorkflowDriver,
                productionProcessSafetyReader);
            ProductionReceiptStoreStepExecutorTests();
            ProductionCertificateCreationDriverIntegrationTests();
            ProductionSignedAssetsCreationDriverIntegrationTests();
            ProductionPreSecurityReadbackDriverIntegrationTests();
            ProductionBitLockerSuspensionDriverIntegrationTests();
            ProductionInstallWindowDriverIntegrationTests();
            ProductionRunOneTrialDriverIntegrationTests();
            WindowsSignedAssetsCreationPortPureTests();
            ProductionReceiptIndexDriverIntegrationTests();
            ProductionJournalAbortDriverIntegrationTests();
            ProductionAssetInvariantAbortDriverIntegrationTests();
            ProductionRootDeviceRollbackDriverIntegrationTests();
            ProductionDriverPackageRollbackDriverIntegrationTests();
            ProductionCertificateRollbackDriverIntegrationTests();
            WindowsRootDeviceRollbackPortPureTests();
            WindowsDriverPackageRollbackPortPureTests();
            WindowsCertificateRollbackPortPureTests();
            WindowsCertificateCreationPortPureTests();
            WindowsBitLockerSuspensionPortPureTests();
            WindowsTestSigningEnablementPortPureTests();
            WindowsSecurityRestorationPortPureTests();
            WindowsFinalRestorationPortPureTests();
            ProductionOrdinaryRollbackAmbiguityDriverIntegrationTests();
            ProductionSignedAssetsRollbackDriverIntegrationTests();
            ProductionSecurityRestorationDriverIntegrationTests();
            StrictCliTests();
            ProcessShapeTests();
            FixedBindingAndNativeSmokePureTests();
            DotnetMembershipBindingPureTests();
            OutputMembershipBindingPureTests();
            ProductionPreflightAdapterPureTests();
            ProcessLifetimeTests();
            ProductionPreflightCollectorPureTests();
            OwnerApprovalV4SelfTests.Run();
            Require(ProductionProofWorkflowDriverSelfTests.Run());
            ReceiptAuthorityTests();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void ProductionReceiptIndexDriverIntegrationTests()
    {
        using Wvac.ProtectedReceipts.SelfTests.SuccessfulFinalRestorationStoreScope scope =
            Wvac.ProtectedReceipts.SelfTests
                .CreateSuccessfulFinalRestorationStoreForOperatorSelfTest();
        ProductionProofWorkflowDriver driver = new(
            new ProductionReceiptStoreStepExecutor());
        RecoverySnapshot before = scope.Facade.Verify();
        int recordCountBefore = scope.RecordCount;

        Require(ProductionProofWorkflowDispatch.Select(before).Action ==
            ProductionProofWorkflowAction.RecordReceiptIndex);
        WorkflowStepResult indexed = driver.AdvanceAsync(
            scope.Facade,
            before,
            CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot after = scope.Facade.Verify();

        Require(indexed.Succeeded);
        Require(indexed.Reason == OperatorReason.Ok);
        Require(indexed.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(scope.RecordCount == recordCountBefore + 1);
        Require(after.ReceiptIndexRecorded && !after.Sealed);
        Require(ProductionProofWorkflowDispatch.Select(after).Action ==
            ProductionProofWorkflowAction.Seal);
        int recordCountBeforeSeal = scope.RecordCount;
        WorkflowStepResult sealedResult = driver.AdvanceAsync(
            scope.Facade,
            after,
            CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot sealedPass = scope.Facade.Verify();
        Require(sealedResult.Succeeded);
        Require(sealedResult.Reason == OperatorReason.Ok);
        Require(sealedResult.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(scope.RecordCount == recordCountBeforeSeal + 1);
        Require(sealedPass.ReceiptIndexRecorded && sealedPass.Sealed &&
            sealedPass.SealPassed);
        Require(ProductionProofWorkflowDispatch.Select(sealedPass).Action ==
            ProductionProofWorkflowAction.End);

        using (Wvac.ProtectedReceipts.SelfTests.SuccessfulSealedStoreScope sealedScope =
               Wvac.ProtectedReceipts.SelfTests
                   .CreateSuccessfulSealedStoreForOperatorSelfTest())
        {
            RecoverySnapshot sealedBefore = sealedScope.Facade.Verify();
            ProductionProofExecutionOutcome wrongAction =
                new ProductionReceiptStoreStepExecutor().ExecuteAsync(
                    sealedScope.Facade,
                    ProductionProofWorkflowAction.RecordReceiptIndex,
                    CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot sealedAfter = sealedScope.Facade.Verify();

            Require(!wrongAction.Succeeded);
            Require(wrongAction.Reason == OperatorReason.StateUnavailable);
            Require(wrongAction.Stop ==
                ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(sealedBefore.ReceiptIndexRecorded && sealedBefore.Sealed);
            Require(sealedAfter.ReceiptIndexRecorded && sealedAfter.Sealed);
            Require(ProductionProofWorkflowDispatch.Select(sealedAfter).Action ==
                ProductionProofWorkflowAction.End);
        }

        using (Wvac.ProtectedReceipts.SelfTests.SuccessfulFinalRestorationStoreScope
               writeFailureScope = Wvac.ProtectedReceipts.SelfTests
                   .CreateSuccessfulFinalRestorationStoreForOperatorSelfTest())
        {
            RecoverySnapshot writeFailureBefore = writeFailureScope.Facade.Verify();
            int writeFailureRecordCount = writeFailureScope.RecordCount;
            writeFailureScope.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate;
            WorkflowStepResult writeFailure = driver.AdvanceAsync(
                writeFailureScope.Facade,
                writeFailureBefore,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot writeFailureAfter = writeFailureScope.Facade.Verify();

            Require(!writeFailure.Succeeded);
            Require(writeFailure.Reason == OperatorReason.StateUnavailable);
            Require(writeFailure.Stop ==
                ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(writeFailureScope.RecordCount == writeFailureRecordCount);
            Require(!writeFailureAfter.ReceiptIndexRecorded &&
                !writeFailureAfter.Sealed);
            Require(ProductionProofWorkflowDispatch.Select(writeFailureAfter).Action ==
                ProductionProofWorkflowAction.RecordReceiptIndex);
        }

        using (Wvac.ProtectedReceipts.SelfTests.SuccessfulFinalRestorationStoreScope
               commitScope = Wvac.ProtectedReceipts.SelfTests
                   .CreateSuccessfulFinalRestorationStoreForOperatorSelfTest())
        {
            RecoverySnapshot commitBefore = commitScope.Facade.Verify();
            int commitRecordCount = commitScope.RecordCount;
            commitScope.Store.CrashPoint = AtomicWriteCrashPoint.AfterAtomicRename;
            WorkflowStepResult committed = driver.AdvanceAsync(
                commitScope.Facade,
                commitBefore,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot commitAfter = commitScope.Facade.Verify();

            Require(committed.Succeeded);
            Require(committed.Reason == OperatorReason.Ok);
            Require(committed.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(commitScope.RecordCount == commitRecordCount + 1);
            Require(commitAfter.ReceiptIndexRecorded && !commitAfter.Sealed);
            Require(ProductionProofWorkflowDispatch.Select(commitAfter).Action ==
                ProductionProofWorkflowAction.Seal);
        }
    }

    private static void ProductionCertificateCreationDriverIntegrationTests()
    {
        using (TempReceiptScope scope = new())
        {
            InitializeReceipt(scope, out _);
            FakeCertificateCreationPort port = new(
                CompleteCertificateCreationObservation());
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            RecoverySnapshot before = scope.Facade.Verify();
            int recordCountBefore = scope.RecordCount;

            Require(ProductionProofWorkflowDispatch.Select(before).Action ==
                ProductionProofWorkflowAction.CreateTestCertificate);
            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = scope.Facade.Verify();

            Require(result.Succeeded && result.Reason == OperatorReason.Ok);
            Require(result.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(scope.RecordCount == recordCountBefore + 4);
            Require(after.Phase ==
                nameof(ProductionProofWorkflowPhase.SignedAssetsStarted));
            Require(port.CreateCallCount == 1 && port.ReadCallCount == 0);

            ProductionProofExecutionOutcome wrongAction =
                new ProductionReceiptStoreStepExecutor(port).ExecuteAsync(
                    scope.Facade,
                    ProductionProofWorkflowAction.CreateTestCertificate,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!wrongAction.Succeeded &&
                wrongAction.Reason == OperatorReason.StateUnavailable &&
                wrongAction.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(port.CreateCallCount == 1 && port.ReadCallCount == 0);
        }

        using (TempReceiptScope scope = new())
        {
            InitializeReceipt(scope, out _);
            FakeCertificateCreationPort port = new(
                CompleteCertificateCreationObservation());
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            RecoverySnapshot before = scope.Facade.Verify();
            int recordCountBefore = scope.RecordCount;
            scope.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate;

            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = scope.Facade.Verify();

            Require(!result.Succeeded &&
                result.Reason == OperatorReason.StateUnavailable &&
                result.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(scope.RecordCount == recordCountBefore);
            Require(after.Phase ==
                nameof(ProductionProofWorkflowPhase.CertificateStarted));
            Require(port.CreateCallCount == 0 && port.ReadCallCount == 0);
        }

        using (TempReceiptScope scope = new())
        {
            InitializeReceipt(scope, out _);
            FakeCertificateCreationPort initialPort = new(
                CompleteCertificateCreationObservation());
            ProductionProofWorkflowDriver initialDriver = new(
                new ProductionReceiptStoreStepExecutor(initialPort));
            RecoverySnapshot before = scope.Facade.Verify();
            int recordCountBefore = scope.RecordCount;
            scope.Store.CrashPoint = AtomicWriteCrashPoint.AfterCommitAtomicRename;

            WorkflowStepResult stopped = initialDriver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot started = scope.Facade.Verify();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.StateUnavailable &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(scope.RecordCount == recordCountBefore + 2);
            Require(started.Phase ==
                nameof(ProductionProofWorkflowPhase.CertificateCompleted));
            Require(ProductionProofWorkflowDispatch.Select(started).Action ==
                ProductionProofWorkflowAction.ReconcileStartedTestCertificate);
            Require(initialPort.CreateCallCount == 0 && initialPort.ReadCallCount == 0);

            FakeCertificateCreationPort freshPort = new(
                CompleteCertificateCreationObservation(),
                AbsentCertificateCreationObservation());
            ProductionProofWorkflowDriver freshDriver = new(
                new ProductionReceiptStoreStepExecutor(freshPort));
            WorkflowStepResult reconciled = freshDriver.AdvanceAsync(
                scope.Facade,
                started,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot failed = scope.Facade.Verify();
            Require(!reconciled.Succeeded &&
                reconciled.Reason == OperatorReason.EvidenceGateFailed &&
                reconciled.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(scope.RecordCount == recordCountBefore + 4);
            Require(failed.FailureRecorded && failed.Phase ==
                nameof(ProductionProofWorkflowPhase.Rollback));
            Require(freshPort.CreateCallCount == 0 && freshPort.ReadCallCount == 1);
        }

        using (TempReceiptScope scope = new())
        {
            InitializeReceipt(scope, out _);
            FakeCertificateCreationPort port = new(
                PartialCertificateCreationObservation());
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            RecoverySnapshot before = scope.Facade.Verify();
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = scope.Facade.Verify();
            Require(!result.Succeeded &&
                result.Reason == OperatorReason.EvidenceGateFailed &&
                result.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(scope.RecordCount == recordCountBefore + 4);
            Require(after.FailureRecorded && after.Phase ==
                nameof(ProductionProofWorkflowPhase.Rollback));
            Require(port.CreateCallCount == 1 && port.ReadCallCount == 0);
        }

        using (TempReceiptScope scope = new())
        {
            InitializeReceipt(scope, out _);
            FakeCertificateCreationPort initialPort = new(
                UnknownCertificateCreationObservation());
            ProductionProofWorkflowDriver initialDriver = new(
                new ProductionReceiptStoreStepExecutor(initialPort));
            RecoverySnapshot before = scope.Facade.Verify();
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult stopped = initialDriver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot started = scope.Facade.Verify();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.StateUnavailable &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(scope.RecordCount == recordCountBefore + 2);
            Require(started.Phase ==
                nameof(ProductionProofWorkflowPhase.CertificateCompleted));
            Require(initialPort.CreateCallCount == 1 &&
                initialPort.ReadCallCount == 0);

            FakeCertificateCreationPort freshPort = new(
                CompleteCertificateCreationObservation(),
                UnknownCertificateCreationObservation());
            ProductionProofWorkflowDriver freshDriver = new(
                new ProductionReceiptStoreStepExecutor(freshPort));
            WorkflowStepResult freshStopped = freshDriver.AdvanceAsync(
                scope.Facade,
                started,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot stillStarted = scope.Facade.Verify();
            Require(!freshStopped.Succeeded &&
                freshStopped.Reason == OperatorReason.StateUnavailable &&
                freshStopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(scope.RecordCount == recordCountBefore + 2);
            Require(stillStarted.Phase ==
                nameof(ProductionProofWorkflowPhase.CertificateCompleted));
            Require(freshPort.CreateCallCount == 0 && freshPort.ReadCallCount == 1);
        }

        using (TempReceiptScope scope = new())
        {
            InitializeReceipt(scope, out _);
            FakeCertificateCreationPort port = new(
                CompleteCertificateCreationObservation(),
                onCreate: () => scope.Store.CrashPoint =
                    AtomicWriteCrashPoint.BeforeTempCreate);
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            RecoverySnapshot before = scope.Facade.Verify();
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult stopped = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot started = scope.Facade.Verify();
            Require(!stopped.Succeeded &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(scope.RecordCount == recordCountBefore + 2);
            Require(started.Phase ==
                nameof(ProductionProofWorkflowPhase.CertificateCompleted));
            Require(port.CreateCallCount == 1 && port.ReadCallCount == 0);

            FakeCertificateCreationPort freshPort = new(
                CompleteCertificateCreationObservation());
            ProductionProofWorkflowDriver freshDriver = new(
                new ProductionReceiptStoreStepExecutor(freshPort));
            WorkflowStepResult recovered = freshDriver.AdvanceAsync(
                scope.Facade,
                started,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(recovered.Succeeded && recovered.Reason == OperatorReason.Ok);
            Require(scope.RecordCount == recordCountBefore + 4);
            Require(scope.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.SignedAssetsStarted));
            Require(freshPort.CreateCallCount == 0 && freshPort.ReadCallCount == 1);
        }

        using (TempReceiptScope scope = new())
        {
            InitializeReceipt(scope, out _);
            FakeCertificateCreationPort port = new(
                CompleteCertificateCreationObservation(),
                onCreate: () => scope.Store.CrashPoint =
                    AtomicWriteCrashPoint.AfterCommitAtomicRename);
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            RecoverySnapshot before = scope.Facade.Verify();
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult committed = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(committed.Succeeded && committed.Reason == OperatorReason.Ok);
            Require(committed.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(scope.RecordCount == recordCountBefore + 4);
            Require(scope.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.SignedAssetsStarted));
            Require(port.CreateCallCount == 1 && port.ReadCallCount == 0);
        }
    }

    private static void ProductionSignedAssetsCreationDriverIntegrationTests()
    {
        byte[] inf = Encoding.UTF8.GetBytes("signed-assets-test-inf");
        byte[] sys = Encoding.UTF8.GetBytes("signed-assets-test-sys");
        byte[] cat = Encoding.UTF8.GetBytes("signed-assets-test-cat");

        using (TempReceiptScope scope = new())
        {
            FakeSignedAssetsCreationPort signedAssetsPort = new(inf, sys, cat);
            ProductionProofWorkflowDriver driver = PrepareSignedAssetsScope(
                scope, inf, sys, cat, signedAssetsPort);
            RecoverySnapshot before = scope.Facade.Verify();
            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = scope.Facade.Verify();
            Require(result.Succeeded && result.Reason == OperatorReason.Ok);
            Require(result.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(after.Phase ==
                nameof(ProductionProofWorkflowPhase.SignedAssetsReceipt));
            Require(signedAssetsPort.CallCount == 1);
            Require(after.SignedPackageAssetState == "present");

            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.RecordSignedAssets);
            WorkflowStepResult recorded = driver.AdvanceAsync(
                scope.Facade,
                after,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot afterReceipt = scope.Facade.Verify();
            Require(recorded.Succeeded && recorded.Reason == OperatorReason.Ok);
            Require(recorded.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(afterReceipt.Phase ==
                nameof(ProductionProofWorkflowPhase.PreSecurityReadback));
            Require(afterReceipt.SignedPackageAssetState == "present");
            Require(ProductionProofWorkflowDispatch.Select(afterReceipt).Action ==
                ProductionProofWorkflowAction.ReadPreSecurityBaseline);
        }

        using (TempReceiptScope wrongAction = new())
        {
            InitializeReceipt(wrongAction, out _, inf, sys, cat);
            FakeSignedAssetsCreationPort port = new(inf, sys, cat);
            int recordCountBefore = wrongAction.RecordCount;
            ProductionProofExecutionOutcome outcome =
                new ProductionReceiptStoreStepExecutor(
                    new FakeCertificateCreationPort(
                        CompleteCertificateCreationObservation()),
                    port).ExecuteAsync(
                        wrongAction.Facade,
                        ProductionProofWorkflowAction.CreateSignedAssets,
                        CancellationToken.None).GetAwaiter().GetResult();
            Require(!outcome.Succeeded &&
                outcome.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(port.CallCount == 0);
            Require(wrongAction.RecordCount == recordCountBefore);
        }

        using (TempReceiptScope wrongReceiptAction = new())
        {
            InitializeReceipt(wrongReceiptAction, out _, inf, sys, cat);
            int recordCountBefore = wrongReceiptAction.RecordCount;
            ProductionProofExecutionOutcome outcome =
                new ProductionReceiptStoreStepExecutor(
                    new FakeCertificateCreationPort(
                        CompleteCertificateCreationObservation()),
                    new FakeSignedAssetsCreationPort(inf, sys, cat)).ExecuteAsync(
                        wrongReceiptAction.Facade,
                        ProductionProofWorkflowAction.RecordSignedAssets,
                        CancellationToken.None).GetAwaiter().GetResult();
            Require(!outcome.Succeeded &&
                outcome.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(wrongReceiptAction.RecordCount == recordCountBefore);
        }

        using (TempReceiptScope appendFailure = new())
        {
            FakeSignedAssetsCreationPort port = new(inf, sys, cat);
            ProductionProofWorkflowDriver driver = PrepareSignedAssetsScope(
                appendFailure, inf, sys, cat, port);
            WorkflowStepResult created = driver.AdvanceAsync(
                appendFailure.Facade,
                appendFailure.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(created.Succeeded);
            RecoverySnapshot before = appendFailure.Facade.Verify();
            int recordCountBefore = appendFailure.RecordCount;
            appendFailure.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate;

            WorkflowStepResult stopped = driver.AdvanceAsync(
                appendFailure.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = appendFailure.Facade.Verify();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.StateUnavailable &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(after.Phase ==
                nameof(ProductionProofWorkflowPhase.SignedAssetsReceipt));
            Require(appendFailure.RecordCount == recordCountBefore);
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.RecordSignedAssets);
        }

        using (TempReceiptScope committedBeforeThrow = new())
        {
            FakeSignedAssetsCreationPort port = new(inf, sys, cat);
            ProductionProofWorkflowDriver driver = PrepareSignedAssetsScope(
                committedBeforeThrow, inf, sys, cat, port);
            WorkflowStepResult created = driver.AdvanceAsync(
                committedBeforeThrow.Facade,
                committedBeforeThrow.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(created.Succeeded);
            RecoverySnapshot before = committedBeforeThrow.Facade.Verify();
            int recordCountBefore = committedBeforeThrow.RecordCount;
            committedBeforeThrow.Store.CrashPoint =
                AtomicWriteCrashPoint.AfterCommitAtomicRename;

            WorkflowStepResult committed = driver.AdvanceAsync(
                committedBeforeThrow.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = committedBeforeThrow.Facade.Verify();
            Require(committed.Succeeded && committed.Reason == OperatorReason.Ok);
            Require(committed.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(after.Phase ==
                nameof(ProductionProofWorkflowPhase.PreSecurityReadback));
            Require(committedBeforeThrow.RecordCount == recordCountBefore + 2);

            FakeSecurityRestorationPort unavailableReadback = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('a', 64)));
            ProductionProofWorkflowDriver freshDriver = new(
                new ProductionReceiptStoreStepExecutor(unavailableReadback));
            WorkflowStepResult freshStopped = freshDriver.AdvanceAsync(
                committedBeforeThrow.Facade,
                after,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!freshStopped.Succeeded &&
                freshStopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(unavailableReadback.ReadbackCount == 1);
            Require(committedBeforeThrow.RecordCount == recordCountBefore + 2);
            Require(committedBeforeThrow.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.PreSecurityReadback));
        }

        using (TempReceiptScope startFailure = new())
        {
            FakeSignedAssetsCreationPort port = new(inf, sys, cat);
            ProductionProofWorkflowDriver driver = PrepareSignedAssetsScope(
                startFailure, inf, sys, cat, port);
            startFailure.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate;
            WorkflowStepResult outcome = driver.AdvanceAsync(
                startFailure.Facade,
                startFailure.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!outcome.Succeeded &&
                outcome.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(port.CallCount == 0);
            Require(startFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.SignedAssetsStarted));
        }

        using (TempReceiptScope partial = new())
        {
            FakeSignedAssetsCreationPort port = new(
                inf, sys, cat, SignedAssetsCreationState.Partial);
            ProductionProofWorkflowDriver driver = PrepareSignedAssetsScope(
                partial, inf, sys, cat, port);
            WorkflowStepResult outcome = driver.AdvanceAsync(
                partial.Facade,
                partial.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = partial.Facade.Verify();
            Require(!outcome.Succeeded &&
                outcome.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(port.CallCount == 1);
            Require(after.Phase == nameof(ProductionProofWorkflowPhase.Rollback));
            Require(after.Mutations.Single(static mutation =>
                mutation.ForwardId == "create-signed-assets").SelectorPresent);
        }

        using (TempReceiptScope uncertain = new())
        {
            FakeSignedAssetsCreationPort first = new(
                inf, sys, cat, SignedAssetsCreationState.Unknown);
            ProductionProofWorkflowDriver firstDriver = PrepareSignedAssetsScope(
                uncertain, inf, sys, cat, first);
            WorkflowStepResult firstOutcome = firstDriver.AdvanceAsync(
                uncertain.Facade,
                uncertain.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!firstOutcome.Succeeded &&
                firstOutcome.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(ProductionProofWorkflowDispatch.Select(uncertain.Facade.Verify()).Action ==
                ProductionProofWorkflowAction.ReconcileStartedSignedAssets);

            FakeSignedAssetsCreationPort fresh = new(inf, sys, cat);
            ProductionProofWorkflowDriver freshDriver = new(
                new ProductionReceiptStoreStepExecutor(
                    new FakeCertificateCreationPort(
                        CompleteCertificateCreationObservation()),
                    fresh));
            WorkflowStepResult reconciled = freshDriver.AdvanceAsync(
                uncertain.Facade,
                uncertain.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!reconciled.Succeeded &&
                reconciled.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(fresh.CallCount == 0);
            Require(uncertain.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.Rollback));
        }

        using (TempReceiptScope committedBeforeThrow = new())
        {
            FakeSignedAssetsCreationPort port = new(inf, sys, cat);
            ProductionProofWorkflowDriver driver = PrepareSignedAssetsScope(
                committedBeforeThrow, inf, sys, cat, port);
            committedBeforeThrow.Store.PackageCrashPoint =
                AtomicPackageCrashPoint.AfterDurableSelectorAppend;
            WorkflowStepResult outcome = driver.AdvanceAsync(
                committedBeforeThrow.Facade,
                committedBeforeThrow.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(outcome.Succeeded &&
                outcome.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(committedBeforeThrow.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.SignedAssetsReceipt));
            Require(port.CallCount == 1);
        }
    }

    private static ProductionProofWorkflowDriver PrepareSignedAssetsScope(
        TempReceiptScope scope,
        byte[] inf,
        byte[] sys,
        byte[] cat,
        ISignedAssetsCreationPort signedAssetsPort)
    {
        InitializeReceipt(scope, out _, inf, sys, cat);
        ProductionProofWorkflowDriver driver = new(
            new ProductionReceiptStoreStepExecutor(
                new FakeCertificateCreationPort(
                    CompleteCertificateCreationObservation()),
                signedAssetsPort));
        WorkflowStepResult certificateResult = driver.AdvanceAsync(
            scope.Facade,
            scope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(certificateResult.Succeeded);
        RecoverySnapshot current = scope.Facade.Verify();
        Require(current.Phase ==
            nameof(ProductionProofWorkflowPhase.SignedAssetsStarted));
        Require(ProductionProofWorkflowDispatch.Select(current).Action ==
            ProductionProofWorkflowAction.CreateSignedAssets);
        return driver;
    }

    private static void ProductionPreSecurityReadbackDriverIntegrationTests()
    {
        byte[] inf = Encoding.UTF8.GetBytes("pre-security-test-inf");
        byte[] sys = Encoding.UTF8.GetBytes("pre-security-test-sys");
        byte[] cat = Encoding.UTF8.GetBytes("pre-security-test-cat");

        using (TempReceiptScope scope = new())
        {
            PreparePreSecurityReadbackScope(scope, inf, sys, cat);
            JsonElement payload = PreSecurityReadbackPayload(scope);
            FakeSecurityRestorationPort port = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('a', 64)),
                new SecurityRestorationReadback(
                    true,
                    payload,
                    PreSecurityVolumeIdentitySha256()));
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            RecoverySnapshot before = scope.Facade.Verify();
            int recordCountBefore = scope.RecordCount;

            Require(ProductionProofWorkflowDispatch.Select(before).Action ==
                ProductionProofWorkflowAction.ReadPreSecurityBaseline);
            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = scope.Facade.Verify();
            Require(result.Succeeded && result.Reason == OperatorReason.Ok);
            Require(result.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(after.Phase ==
                nameof(ProductionProofWorkflowPhase.BitLockerStarted));
            Require(scope.RecordCount == recordCountBefore + 2);
            Require(port.ReadbackCount == 1 && port.RestoreCount == 0 &&
                port.BitLockerRestoreCount == 0);
        }

        using (TempReceiptScope wrongAction = new())
        {
            InitializeReceipt(wrongAction, out _, inf, sys, cat);
            FakeSecurityRestorationPort port = PreSecurityReadbackPort(wrongAction);
            int recordCountBefore = wrongAction.RecordCount;
            ProductionProofExecutionOutcome outcome =
                new ProductionReceiptStoreStepExecutor(port).ExecuteAsync(
                    wrongAction.Facade,
                    ProductionProofWorkflowAction.ReadPreSecurityBaseline,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!outcome.Succeeded &&
                outcome.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(port.ReadbackCount == 0);
            Require(wrongAction.RecordCount == recordCountBefore);
        }

        using (TempReceiptScope evidenceFailure = new())
        {
            PreparePreSecurityReadbackScope(evidenceFailure, inf, sys, cat);
            FakeSecurityRestorationPort port = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('b', 64)),
                new SecurityRestorationReadback(
                    true,
                    PreSecurityReadbackPayload(evidenceFailure, pass: false),
                    PreSecurityVolumeIdentitySha256()));
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            int recordCountBefore = evidenceFailure.RecordCount;
            WorkflowStepResult outcome = driver.AdvanceAsync(
                evidenceFailure.Facade,
                evidenceFailure.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!outcome.Succeeded &&
                outcome.Reason == OperatorReason.EvidenceGateFailed &&
                outcome.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(port.ReadbackCount == 1);
            Require(evidenceFailure.RecordCount == recordCountBefore);
            Require(evidenceFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.PreSecurityReadback));
        }

        using (TempReceiptScope missingVolumeIdentity = new())
        {
            PreparePreSecurityReadbackScope(missingVolumeIdentity, inf, sys, cat);
            JsonElement payload = PreSecurityReadbackPayload(missingVolumeIdentity);
            FakeSecurityRestorationPort port = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('d', 64)),
                new SecurityRestorationReadback(true, payload));
            int recordCountBefore = missingVolumeIdentity.RecordCount;
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(port)).AdvanceAsync(
                    missingVolumeIdentity.Facade,
                    missingVolumeIdentity.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.StateUnavailable &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(port.ReadbackCount == 1);
            Require(missingVolumeIdentity.RecordCount == recordCountBefore);
        }

        using (TempReceiptScope driftedVolumeIdentity = new())
        {
            PreparePreSecurityReadbackScope(driftedVolumeIdentity, inf, sys, cat);
            JsonElement payload = PreSecurityReadbackPayload(driftedVolumeIdentity);
            FakeSecurityRestorationPort port = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('e', 64)),
                new SecurityRestorationReadback(true, payload, new string('f', 64)));
            int recordCountBefore = driftedVolumeIdentity.RecordCount;
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(port)).AdvanceAsync(
                    driftedVolumeIdentity.Facade,
                    driftedVolumeIdentity.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.StateUnavailable &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(port.ReadbackCount == 1);
            Require(driftedVolumeIdentity.RecordCount == recordCountBefore);
        }

        using (TempReceiptScope malformedPayload = new())
        {
            PreparePreSecurityReadbackScope(malformedPayload, inf, sys, cat);
            FakeSecurityRestorationPort port = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('1', 64)),
                new SecurityRestorationReadback(
                    true,
                    StrictJson.ToElement(Array.Empty<object>()),
                    PreSecurityVolumeIdentitySha256()));
            int recordCountBefore = malformedPayload.RecordCount;
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(port)).AdvanceAsync(
                    malformedPayload.Facade,
                    malformedPayload.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.StateUnavailable &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(port.ReadbackCount == 1);
            Require(malformedPayload.RecordCount == recordCountBefore);
        }

        using (TempReceiptScope preWriteFailure = new())
        {
            PreparePreSecurityReadbackScope(preWriteFailure, inf, sys, cat);
            FakeSecurityRestorationPort firstPort =
                PreSecurityReadbackPort(preWriteFailure);
            ProductionProofWorkflowDriver firstDriver = new(
                new ProductionReceiptStoreStepExecutor(firstPort));
            int recordCountBefore = preWriteFailure.RecordCount;
            preWriteFailure.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate;
            WorkflowStepResult stopped = firstDriver.AdvanceAsync(
                preWriteFailure.Facade,
                preWriteFailure.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.StateUnavailable &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(firstPort.ReadbackCount == 1);
            Require(preWriteFailure.RecordCount == recordCountBefore);
            Require(preWriteFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.PreSecurityReadback));

            FakeSecurityRestorationPort freshPort =
                PreSecurityReadbackPort(preWriteFailure);
            WorkflowStepResult recovered = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(freshPort)).AdvanceAsync(
                    preWriteFailure.Facade,
                    preWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(recovered.Succeeded &&
                recovered.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(freshPort.ReadbackCount == 1);
            Require(preWriteFailure.RecordCount == recordCountBefore + 2);
            Require(preWriteFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.BitLockerStarted));
        }

        using (TempReceiptScope committedBeforeThrow = new())
        {
            PreparePreSecurityReadbackScope(committedBeforeThrow, inf, sys, cat);
            FakeSecurityRestorationPort port =
                PreSecurityReadbackPort(committedBeforeThrow);
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            int recordCountBefore = committedBeforeThrow.RecordCount;
            committedBeforeThrow.Store.CrashPoint =
                AtomicWriteCrashPoint.AfterCommitAtomicRename;
            WorkflowStepResult committed = driver.AdvanceAsync(
                committedBeforeThrow.Facade,
                committedBeforeThrow.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(committed.Succeeded &&
                committed.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(port.ReadbackCount == 1);
            Require(committedBeforeThrow.RecordCount == recordCountBefore + 2);
            RecoverySnapshot after = committedBeforeThrow.Facade.Verify();
            Require(after.Phase ==
                nameof(ProductionProofWorkflowPhase.BitLockerStarted));

            FakeSecurityRestorationPort freshPort =
                PreSecurityReadbackPort(committedBeforeThrow);
            WorkflowStepResult freshStopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(freshPort)).AdvanceAsync(
                    committedBeforeThrow.Facade,
                    after,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!freshStopped.Succeeded &&
                freshStopped.Reason == OperatorReason.EvidenceGateFailed &&
                freshStopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(freshPort.ReadbackCount == 0);
            Require(committedBeforeThrow.RecordCount == recordCountBefore + 2);
        }
    }

    private static FakeSecurityRestorationPort PreSecurityReadbackPort(
        TempReceiptScope scope) => new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('c', 64)),
            new SecurityRestorationReadback(
                true,
                PreSecurityReadbackPayload(scope),
                PreSecurityVolumeIdentitySha256()));

    private static FakeSecurityRestorationPort SecureBootDisabledReadbackPort(
        TempReceiptScope scope,
        bool pass = true) => new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('a', 64)),
            new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    "secure-boot-off",
                    manifest: scope.Facade.ReadManifest(),
                    secureBootOverride: pass ? null : true)),
            testSigningEnablement: new TestSigningEnablementObservation(
                TestSigningEnablementInvocation.Succeeded,
                0,
                new string('e', 64)));

    private static FakeSecurityRestorationPort TestSigningEnabledReadbackPort(
        TempReceiptScope scope,
        bool pass = true,
        string? bootTimeOverride = null) => new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('a', 64)),
            new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    "testsigning-on",
                    pass,
                    bootTimeOverride,
                    manifest: scope.Facade.ReadManifest())));

    private static void ProductionBitLockerSuspensionDriverIntegrationTests()
    {
        byte[] inf = Encoding.UTF8.GetBytes("bitlocker-forward-test-inf");
        byte[] sys = Encoding.UTF8.GetBytes("bitlocker-forward-test-sys");
        byte[] cat = Encoding.UTF8.GetBytes("bitlocker-forward-test-cat");
        using TempReceiptScope scope = new();
        PreparePreSecurityReadbackScope(scope, inf, sys, cat);
        WorkflowStepResult baseline = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(
                PreSecurityReadbackPort(scope))).AdvanceAsync(
                    scope.Facade,
                    scope.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
        Require(baseline.Succeeded);

        RecoverySnapshot before = scope.Facade.Verify();
        Require(ProductionProofWorkflowDispatch.Select(before).Action ==
            ProductionProofWorkflowAction.SuspendBitLocker);
        FakeBitLockerSuspensionPort port = new();
        WorkflowStepResult result = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(port)).AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot after = scope.Facade.Verify();

        Require(result.Succeeded && result.Reason == OperatorReason.Ok);
        Require(result.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(after.Phase ==
            nameof(ProductionProofWorkflowPhase.BitLockerSuspendedReadback));
        Require(port.SuspendCount == 1 && port.ReadbackCount == 0);

        Require(ProductionProofWorkflowDispatch.Select(after).Action ==
            ProductionProofWorkflowAction.ReadBitLockerSuspended);
        FakeSecurityRestorationPort suspendedReadbackPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('a', 64)),
            new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    "bitlocker-suspended",
                    manifest: scope.Facade.ReadManifest())));
        WorkflowStepResult readback = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(suspendedReadbackPort)).AdvanceAsync(
                scope.Facade,
                after,
                CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot afterReadback = scope.Facade.Verify();
        Require(readback.Succeeded && readback.Reason == OperatorReason.Ok);
        Require(readback.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(afterReadback.Phase ==
            nameof(ProductionProofWorkflowPhase.SecureBootStarted));
        Require(suspendedReadbackPort.ReadbackCount == 1 &&
            suspendedReadbackPort.RestoreCount == 0 &&
            suspendedReadbackPort.BitLockerRestoreCount == 0);

        WorkflowStepResult secureBootRequest = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(suspendedReadbackPort)).AdvanceAsync(
                scope.Facade,
                afterReadback,
                CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot afterSecureBootRequest = scope.Facade.Verify();
        Require(secureBootRequest.Succeeded &&
            secureBootRequest.Reason == OperatorReason.Ok);
        Require(secureBootRequest.Stop ==
            ProductionProofAdvanceStop.PhysicalActionRequired);
        Require(afterSecureBootRequest.Phase ==
            nameof(ProductionProofWorkflowPhase.SecureBootCompleted));
        Require(afterSecureBootRequest.ActiveMutationIds.SequenceEqual(
            [
                "create-test-certificate",
                "create-signed-assets",
                "suspend-bitlocker",
                "disable-secure-boot",
            ],
            StringComparer.Ordinal));
        Require(suspendedReadbackPort.ReadbackCount == 1 &&
            suspendedReadbackPort.RestoreCount == 0 &&
            suspendedReadbackPort.BitLockerRestoreCount == 0);

        int secureBootCompletionRecordCount = scope.RecordCount;
        FakeSecurityRestorationPort secureBootInvalidPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('a', 64)),
            new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    "secure-boot-off",
                    pass: false,
                    manifest: scope.Facade.ReadManifest())));
        WorkflowStepResult secureBootInvalid = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(secureBootInvalidPort)).AdvanceAsync(
                scope.Facade,
                afterSecureBootRequest,
                CancellationToken.None).GetAwaiter().GetResult();
        Require(!secureBootInvalid.Succeeded &&
            secureBootInvalid.Reason == OperatorReason.StateUnavailable &&
            secureBootInvalid.Stop ==
                ProductionProofAdvanceStop.AppendFailureNoRetry);
        Require(secureBootInvalidPort.ReadbackCount == 1);
        Require(scope.RecordCount == secureBootCompletionRecordCount);
        Require(scope.Facade.Verify().Phase ==
            nameof(ProductionProofWorkflowPhase.SecureBootCompleted));

        FakeSecurityRestorationPort secureBootNotReadyPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('a', 64)),
            new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    "secure-boot-off",
                    manifest: scope.Facade.ReadManifest(),
                    secureBootOverride: true)));
        WorkflowStepResult secureBootWaiting = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(secureBootNotReadyPort)).AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        Require(secureBootWaiting.Succeeded &&
            secureBootWaiting.Reason == OperatorReason.Ok &&
            secureBootWaiting.Stop ==
                ProductionProofAdvanceStop.PhysicalActionRequired);
        Require(secureBootNotReadyPort.ReadbackCount == 1);
        Require(scope.RecordCount == secureBootCompletionRecordCount);
        Require(scope.Facade.Verify().Phase ==
            nameof(ProductionProofWorkflowPhase.SecureBootCompleted));

        FakeSecurityRestorationPort secureBootSameBootPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('a', 64)),
            new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    "secure-boot-off",
                    bootTimeOverride: "2026-08-22T00:00:00Z",
                    manifest: scope.Facade.ReadManifest())));
        WorkflowStepResult sameBootWaiting = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(secureBootSameBootPort)).AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        Require(sameBootWaiting.Succeeded &&
            sameBootWaiting.Stop ==
                ProductionProofAdvanceStop.PhysicalActionRequired);
        Require(secureBootSameBootPort.ReadbackCount == 1);
        Require(scope.RecordCount == secureBootCompletionRecordCount);
        Require(scope.Facade.Verify().Phase ==
            nameof(ProductionProofWorkflowPhase.SecureBootCompleted));

        FakeSecurityRestorationPort secureBootOffPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('a', 64)),
            new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    "secure-boot-off",
                    manifest: scope.Facade.ReadManifest())));
        WorkflowStepResult secureBootCompleted = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(secureBootOffPort)).AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot afterSecureBootCompletion = scope.Facade.Verify();
        Require(secureBootCompleted.Succeeded &&
            secureBootCompleted.Reason == OperatorReason.Ok &&
            secureBootCompleted.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(secureBootOffPort.ReadbackCount == 1);
        Require(scope.RecordCount == secureBootCompletionRecordCount + 2);
        Require(afterSecureBootCompletion.Phase ==
            nameof(ProductionProofWorkflowPhase.SecureBootOffReadback));
        Require(ProductionProofWorkflowDispatch.Select(afterSecureBootCompletion).Action ==
            ProductionProofWorkflowAction.ReadSecureBootDisabled);

        FakeSecurityRestorationPort secureBootReadbackPort =
            SecureBootDisabledReadbackPort(scope);
        WorkflowStepResult secureBootReadback = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(secureBootReadbackPort)).AdvanceAsync(
                scope.Facade,
                afterSecureBootCompletion,
                CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot afterSecureBootReadback = scope.Facade.Verify();
        Require(secureBootReadback.Succeeded &&
            secureBootReadback.Reason == OperatorReason.Ok &&
            secureBootReadback.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(secureBootReadbackPort.ReadbackCount == 1);
        Require(scope.RecordCount == secureBootCompletionRecordCount + 4);
        Require(afterSecureBootReadback.Phase ==
            nameof(ProductionProofWorkflowPhase.TestSigningStarted));
        Require(ProductionProofWorkflowDispatch.Select(afterSecureBootReadback).Action ==
            ProductionProofWorkflowAction.EnableTestSigning);
        int testSigningRecordCount = scope.RecordCount;
        WorkflowStepResult testSigningStarted = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(secureBootReadbackPort)).AdvanceAsync(
                scope.Facade,
                afterSecureBootReadback,
                CancellationToken.None).GetAwaiter().GetResult();
        Require(testSigningStarted.Succeeded &&
            testSigningStarted.Reason == OperatorReason.Ok &&
            testSigningStarted.Stop == ProductionProofAdvanceStop.RebootRequired);
        Require(scope.RecordCount == testSigningRecordCount + 2);
        RecoverySnapshot afterTestSigningStart = scope.Facade.Verify();
        Require(afterTestSigningStart.Phase ==
            nameof(ProductionProofWorkflowPhase.TestSigningCompleted));
        Require(secureBootReadbackPort.TestSigningPrepareCount == 1 &&
            secureBootReadbackPort.TestSigningExecuteCount == 1);
        FakeSecurityRestorationPort testSigningReadbackPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('a', 64)),
            new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    "testsigning-on",
                    manifest: scope.Facade.ReadManifest())));
        WorkflowStepResult testSigningReconciled =
            new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(testSigningReadbackPort))
                .AdvanceAsync(
                    scope.Facade,
                    afterTestSigningStart,
                    CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot afterTestSigningReconcile = scope.Facade.Verify();
        Require(testSigningReconciled.Succeeded &&
            testSigningReconciled.Reason == OperatorReason.Ok &&
            testSigningReconciled.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(testSigningReadbackPort.ReadbackCount == 1);
        Require(scope.RecordCount == testSigningRecordCount + 4);
        Require(afterTestSigningReconcile.Phase ==
            nameof(ProductionProofWorkflowPhase.TestSigningOnReadback));
        Require(ProductionProofWorkflowDispatch.Select(
                afterTestSigningReconcile).Action ==
            ProductionProofWorkflowAction.ReadTestSigningEnabled);
        int testSigningReadbackRecordCount = scope.RecordCount;
        FakeSecurityRestorationPort freshTestSigningReadbackPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('a', 64)),
            new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    "testsigning-on",
                    manifest: scope.Facade.ReadManifest())));
        WorkflowStepResult testSigningReadback = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(freshTestSigningReadbackPort))
            .AdvanceAsync(
                scope.Facade,
                afterTestSigningReconcile,
                CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot afterTestSigningReadback = scope.Facade.Verify();
        Require(testSigningReadback.Succeeded &&
            testSigningReadback.Reason == OperatorReason.Ok &&
            testSigningReadback.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(freshTestSigningReadbackPort.ReadbackCount == 1);
        Require(scope.RecordCount == testSigningReadbackRecordCount + 2);
        Require(afterTestSigningReadback.Phase ==
            nameof(ProductionProofWorkflowPhase.InstallWindowStart));
        Require(ProductionProofWorkflowDispatch.Select(
                afterTestSigningReadback).Action ==
            ProductionProofWorkflowAction.RunInstallWindow);
        FakeSecurityRestorationPort duplicateTestSigningReadbackPort =
            TestSigningEnabledReadbackPort(scope);
        ProductionProofExecutionOutcome duplicateTestSigningReadback =
            new ProductionReceiptStoreStepExecutor(duplicateTestSigningReadbackPort)
                .ExecuteAsync(
                    scope.Facade,
                    ProductionProofWorkflowAction.ReadTestSigningEnabled,
                    CancellationToken.None).GetAwaiter().GetResult();
        Require(!duplicateTestSigningReadback.Succeeded &&
            duplicateTestSigningReadback.Stop ==
                ProductionProofAdvanceStop.AppendFailureNoRetry);
        Require(duplicateTestSigningReadbackPort.ReadbackCount == 0);
        Require(scope.RecordCount == testSigningReadbackRecordCount + 2);

        using (TempReceiptScope invalidTestSigningReadback = new())
        {
            AdvanceToTestSigningOnReadback(
                invalidTestSigningReadback, inf, sys, cat);
            int recordCountBefore = invalidTestSigningReadback.RecordCount;
            FakeSecurityRestorationPort invalidPort =
                TestSigningEnabledReadbackPort(
                    invalidTestSigningReadback,
                    pass: false);
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(invalidPort)).AdvanceAsync(
                    invalidTestSigningReadback.Facade,
                    invalidTestSigningReadback.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.EvidenceGateFailed &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(invalidPort.ReadbackCount == 1);
            Require(invalidTestSigningReadback.RecordCount == recordCountBefore);
            Require(invalidTestSigningReadback.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.TestSigningOnReadback));
        }

        using (TempReceiptScope sameBootTestSigningReadback = new())
        {
            AdvanceToTestSigningOnReadback(
                sameBootTestSigningReadback, inf, sys, cat);
            int recordCountBefore = sameBootTestSigningReadback.RecordCount;
            FakeSecurityRestorationPort sameBootPort =
                TestSigningEnabledReadbackPort(
                    sameBootTestSigningReadback,
                    bootTimeOverride: "2026-08-22T00:01:00Z");
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(sameBootPort)).AdvanceAsync(
                    sameBootTestSigningReadback.Facade,
                    sameBootTestSigningReadback.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.EvidenceGateFailed &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(sameBootPort.ReadbackCount == 1);
            Require(sameBootTestSigningReadback.RecordCount == recordCountBefore);
            Require(sameBootTestSigningReadback.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.TestSigningOnReadback));
        }

        using (TempReceiptScope testSigningReadbackPreWriteFailure = new())
        {
            AdvanceToTestSigningOnReadback(
                testSigningReadbackPreWriteFailure, inf, sys, cat);
            int recordCountBefore = testSigningReadbackPreWriteFailure.RecordCount;
            testSigningReadbackPreWriteFailure.Store.CrashPoint =
                AtomicWriteCrashPoint.BeforeTempCreate;
            FakeSecurityRestorationPort firstPort =
                TestSigningEnabledReadbackPort(
                    testSigningReadbackPreWriteFailure);
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(firstPort)).AdvanceAsync(
                    testSigningReadbackPreWriteFailure.Facade,
                    testSigningReadbackPreWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.StateUnavailable &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(firstPort.ReadbackCount == 1);
            Require(testSigningReadbackPreWriteFailure.RecordCount ==
                recordCountBefore);
            Require(testSigningReadbackPreWriteFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.TestSigningOnReadback));

            FakeSecurityRestorationPort freshPort =
                TestSigningEnabledReadbackPort(
                    testSigningReadbackPreWriteFailure);
            WorkflowStepResult recovered = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(freshPort)).AdvanceAsync(
                    testSigningReadbackPreWriteFailure.Facade,
                    testSigningReadbackPreWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(recovered.Succeeded &&
                recovered.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(freshPort.ReadbackCount == 1);
            Require(testSigningReadbackPreWriteFailure.RecordCount ==
                recordCountBefore + 2);
            Require(testSigningReadbackPreWriteFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.InstallWindowStart));
        }

        using (TempReceiptScope testSigningReadbackCommittedBeforeThrow = new())
        {
            AdvanceToTestSigningOnReadback(
                testSigningReadbackCommittedBeforeThrow, inf, sys, cat);
            int recordCountBefore =
                testSigningReadbackCommittedBeforeThrow.RecordCount;
            testSigningReadbackCommittedBeforeThrow.Store.CrashPoint =
                AtomicWriteCrashPoint.AfterCommitAtomicRename;
            FakeSecurityRestorationPort committedPort =
                TestSigningEnabledReadbackPort(
                    testSigningReadbackCommittedBeforeThrow);
            WorkflowStepResult committed = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(committedPort)).AdvanceAsync(
                    testSigningReadbackCommittedBeforeThrow.Facade,
                    testSigningReadbackCommittedBeforeThrow.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(committed.Succeeded &&
                committed.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(committedPort.ReadbackCount == 1);
            Require(testSigningReadbackCommittedBeforeThrow.RecordCount ==
                recordCountBefore + 2);
            Require(testSigningReadbackCommittedBeforeThrow.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.InstallWindowStart));
        }

        using (TempReceiptScope testSigningRebootPending = new())
        {
            AdvanceToTestSigningCompleted(
                testSigningRebootPending, inf, sys, cat);
            int recordCountBefore = testSigningRebootPending.RecordCount;
            FakeSecurityRestorationPort pendingPort = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('a', 64)),
                new SecurityRestorationReadback(
                    true,
                    Wvac.ProtectedReceipts.SelfTests
                        .SecurityReadbackForOperatorSelfTest(
                            "testsigning-on",
                            bootTimeOverride: "2026-08-22T00:01:00Z",
                            manifest: testSigningRebootPending.Facade.ReadManifest(),
                            testSigningConfiguredWithoutRuntime: true)));
            WorkflowStepResult waiting = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(pendingPort)).AdvanceAsync(
                    testSigningRebootPending.Facade,
                    testSigningRebootPending.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(waiting.Succeeded &&
                waiting.Stop == ProductionProofAdvanceStop.RebootRequired);
            Require(pendingPort.ReadbackCount == 1 &&
                pendingPort.TestSigningPrepareCount == 0 &&
                pendingPort.TestSigningExecuteCount == 0);
            Require(testSigningRebootPending.RecordCount == recordCountBefore);
            Require(testSigningRebootPending.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.TestSigningCompleted));
        }

        using (TempReceiptScope testSigningNotApplied = new())
        {
            AdvanceToTestSigningCompleted(testSigningNotApplied, inf, sys, cat);
            int recordCountBefore = testSigningNotApplied.RecordCount;
            FakeSecurityRestorationPort notAppliedPort = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('a', 64)),
                new SecurityRestorationReadback(
                    true,
                    Wvac.ProtectedReceipts.SelfTests
                        .SecurityReadbackForOperatorSelfTest(
                            "testsigning-on",
                            bootTimeOverride: "2026-08-22T00:01:00Z",
                            manifest: testSigningNotApplied.Facade.ReadManifest(),
                            testSigningNotApplied: true)));
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(notAppliedPort)).AdvanceAsync(
                    testSigningNotApplied.Facade,
                    testSigningNotApplied.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot afterNotApplied =
                testSigningNotApplied.Facade.Verify();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.EvidenceGateFailed &&
                stopped.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(notAppliedPort.ReadbackCount == 1 &&
                notAppliedPort.TestSigningPrepareCount == 0 &&
                notAppliedPort.TestSigningExecuteCount == 0);
            Require(testSigningNotApplied.RecordCount == recordCountBefore + 2);
            Require(afterNotApplied.FailureRecorded && afterNotApplied.Phase ==
                nameof(ProductionProofWorkflowPhase.Rollback));
        }

        using (TempReceiptScope testSigningStartPreWriteFailure = new())
        {
            AdvanceToTestSigningStarted(
                testSigningStartPreWriteFailure, inf, sys, cat);
            int recordCountBefore = testSigningStartPreWriteFailure.RecordCount;
            testSigningStartPreWriteFailure.Store.CrashPoint =
                AtomicWriteCrashPoint.BeforeTempCreate;
            FakeSecurityRestorationPort firstPort =
                SecureBootDisabledReadbackPort(testSigningStartPreWriteFailure);
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(firstPort)).AdvanceAsync(
                    testSigningStartPreWriteFailure.Facade,
                    testSigningStartPreWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(firstPort.TestSigningPrepareCount == 1 &&
                firstPort.TestSigningExecuteCount == 0);
            Require(testSigningStartPreWriteFailure.RecordCount == recordCountBefore);
            Require(testSigningStartPreWriteFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.TestSigningStarted));

            FakeSecurityRestorationPort freshPort =
                SecureBootDisabledReadbackPort(testSigningStartPreWriteFailure);
            WorkflowStepResult recovered = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(freshPort)).AdvanceAsync(
                    testSigningStartPreWriteFailure.Facade,
                    testSigningStartPreWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(recovered.Succeeded &&
                recovered.Stop == ProductionProofAdvanceStop.RebootRequired);
            Require(freshPort.TestSigningPrepareCount == 1 &&
                freshPort.TestSigningExecuteCount == 1);
            Require(testSigningStartPreWriteFailure.RecordCount ==
                recordCountBefore + 2);
        }

        using (TempReceiptScope testSigningStartCommittedBeforeThrow = new())
        {
            AdvanceToTestSigningStarted(
                testSigningStartCommittedBeforeThrow, inf, sys, cat);
            int recordCountBefore = testSigningStartCommittedBeforeThrow.RecordCount;
            testSigningStartCommittedBeforeThrow.Store.CrashPoint =
                AtomicWriteCrashPoint.AfterCommitAtomicRename;
            FakeSecurityRestorationPort firstPort =
                SecureBootDisabledReadbackPort(
                    testSigningStartCommittedBeforeThrow);
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(firstPort)).AdvanceAsync(
                    testSigningStartCommittedBeforeThrow.Facade,
                    testSigningStartCommittedBeforeThrow.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(firstPort.TestSigningPrepareCount == 1 &&
                firstPort.TestSigningExecuteCount == 0);
            Require(testSigningStartCommittedBeforeThrow.RecordCount ==
                recordCountBefore + 2);
            RecoverySnapshot afterStart =
                testSigningStartCommittedBeforeThrow.Facade.Verify();
            Require(afterStart.Phase ==
                nameof(ProductionProofWorkflowPhase.TestSigningCompleted));
            Require(ProductionProofWorkflowDispatch.Select(afterStart).Action ==
                ProductionProofWorkflowAction.ReconcileStartedTestSigningEnable);

            FakeSecurityRestorationPort duplicatePort =
                SecureBootDisabledReadbackPort(
                    testSigningStartCommittedBeforeThrow);
            ProductionProofExecutionOutcome duplicate =
                new ProductionReceiptStoreStepExecutor(duplicatePort).ExecuteAsync(
                    testSigningStartCommittedBeforeThrow.Facade,
                    ProductionProofWorkflowAction.EnableTestSigning,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!duplicate.Succeeded &&
                duplicate.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(duplicatePort.TestSigningPrepareCount == 0 &&
                duplicatePort.TestSigningExecuteCount == 0);

            FakeSecurityRestorationPort freshPort = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('a', 64)),
                new SecurityRestorationReadback(
                    true,
                    Wvac.ProtectedReceipts.SelfTests
                        .SecurityReadbackForOperatorSelfTest(
                            "testsigning-on",
                            manifest: testSigningStartCommittedBeforeThrow.Facade
                                .ReadManifest())));
            WorkflowStepResult reconciled = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(freshPort)).AdvanceAsync(
                    testSigningStartCommittedBeforeThrow.Facade,
                    afterStart,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(reconciled.Succeeded &&
                reconciled.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(freshPort.ReadbackCount == 1 &&
                freshPort.TestSigningPrepareCount == 0 &&
                freshPort.TestSigningExecuteCount == 0);
            Require(testSigningStartCommittedBeforeThrow.RecordCount ==
                recordCountBefore + 4);
        }

        using (TempReceiptScope testSigningCompletionCommittedBeforeThrow = new())
        {
            AdvanceToTestSigningCompleted(
                testSigningCompletionCommittedBeforeThrow, inf, sys, cat);
            int recordCountBefore =
                testSigningCompletionCommittedBeforeThrow.RecordCount;
            testSigningCompletionCommittedBeforeThrow.Store.CrashPoint =
                AtomicWriteCrashPoint.AfterCommitAtomicRename;
            FakeSecurityRestorationPort committedPort = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('a', 64)),
                new SecurityRestorationReadback(
                    true,
                    Wvac.ProtectedReceipts.SelfTests
                        .SecurityReadbackForOperatorSelfTest(
                            "testsigning-on",
                            manifest: testSigningCompletionCommittedBeforeThrow
                                .Facade.ReadManifest())));
            WorkflowStepResult committed = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(committedPort)).AdvanceAsync(
                    testSigningCompletionCommittedBeforeThrow.Facade,
                    testSigningCompletionCommittedBeforeThrow.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(committed.Succeeded &&
                committed.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(committedPort.ReadbackCount == 1);
            Require(testSigningCompletionCommittedBeforeThrow.RecordCount ==
                recordCountBefore + 2);
            Require(testSigningCompletionCommittedBeforeThrow.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.TestSigningOnReadback));

            FakeSecurityRestorationPort duplicatePort = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('a', 64)));
            ProductionProofExecutionOutcome duplicate =
                new ProductionReceiptStoreStepExecutor(duplicatePort).ExecuteAsync(
                    testSigningCompletionCommittedBeforeThrow.Facade,
                    ProductionProofWorkflowAction
                        .ReconcileStartedTestSigningEnable,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!duplicate.Succeeded &&
                duplicate.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(duplicatePort.ReadbackCount == 0);
        }

        using (TempReceiptScope secureBootReadbackInvalid = new())
        {
            AdvanceToSecureBootOffReadback(
                secureBootReadbackInvalid, inf, sys, cat);
            FakeSecurityRestorationPort invalidPort = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('a', 64)),
                new SecurityRestorationReadback(
                    true,
                    Wvac.ProtectedReceipts.SelfTests
                        .SecurityReadbackForOperatorSelfTest(
                            "secure-boot-off",
                            pass: false,
                            manifest: secureBootReadbackInvalid.Facade.ReadManifest())));
            int recordCountBefore = secureBootReadbackInvalid.RecordCount;
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(invalidPort)).AdvanceAsync(
                    secureBootReadbackInvalid.Facade,
                    secureBootReadbackInvalid.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.EvidenceGateFailed &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(invalidPort.ReadbackCount == 1);
            Require(secureBootReadbackInvalid.RecordCount == recordCountBefore);
            Require(secureBootReadbackInvalid.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.SecureBootOffReadback));
        }

        using (TempReceiptScope secureBootReadbackBootDrift = new())
        {
            AdvanceToSecureBootOffReadback(
                secureBootReadbackBootDrift, inf, sys, cat);
            FakeSecurityRestorationPort bootDriftPort = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('a', 64)),
                new SecurityRestorationReadback(
                    true,
                    Wvac.ProtectedReceipts.SelfTests
                        .SecurityReadbackForOperatorSelfTest(
                            "secure-boot-off",
                            bootTimeOverride: "2026-08-22T00:00:00Z",
                            manifest: secureBootReadbackBootDrift.Facade.ReadManifest())));
            int recordCountBefore = secureBootReadbackBootDrift.RecordCount;
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(bootDriftPort)).AdvanceAsync(
                    secureBootReadbackBootDrift.Facade,
                    secureBootReadbackBootDrift.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.EvidenceGateFailed &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(bootDriftPort.ReadbackCount == 1);
            Require(secureBootReadbackBootDrift.RecordCount == recordCountBefore);
            Require(secureBootReadbackBootDrift.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.SecureBootOffReadback));
        }

        using (TempReceiptScope secureBootReadbackPreWriteFailure = new())
        {
            AdvanceToSecureBootOffReadback(
                secureBootReadbackPreWriteFailure, inf, sys, cat);
            int recordCountBefore = secureBootReadbackPreWriteFailure.RecordCount;
            secureBootReadbackPreWriteFailure.Store.CrashPoint =
                AtomicWriteCrashPoint.BeforeTempCreate;
            FakeSecurityRestorationPort firstPort =
                SecureBootDisabledReadbackPort(secureBootReadbackPreWriteFailure);
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(firstPort)).AdvanceAsync(
                    secureBootReadbackPreWriteFailure.Facade,
                    secureBootReadbackPreWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.StateUnavailable &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(firstPort.ReadbackCount == 1);
            Require(secureBootReadbackPreWriteFailure.RecordCount == recordCountBefore);
            Require(secureBootReadbackPreWriteFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.SecureBootOffReadback));

            FakeSecurityRestorationPort freshPort =
                SecureBootDisabledReadbackPort(secureBootReadbackPreWriteFailure);
            WorkflowStepResult recovered = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(freshPort)).AdvanceAsync(
                    secureBootReadbackPreWriteFailure.Facade,
                    secureBootReadbackPreWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(recovered.Succeeded &&
                recovered.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(freshPort.ReadbackCount == 1);
            Require(secureBootReadbackPreWriteFailure.RecordCount ==
                recordCountBefore + 2);
            Require(secureBootReadbackPreWriteFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.TestSigningStarted));
        }

        using (TempReceiptScope secureBootReadbackCommittedBeforeThrow = new())
        {
            AdvanceToSecureBootOffReadback(
                secureBootReadbackCommittedBeforeThrow, inf, sys, cat);
            int recordCountBefore = secureBootReadbackCommittedBeforeThrow.RecordCount;
            secureBootReadbackCommittedBeforeThrow.Store.CrashPoint =
                AtomicWriteCrashPoint.AfterCommitAtomicRename;
            FakeSecurityRestorationPort committedPort =
                SecureBootDisabledReadbackPort(
                    secureBootReadbackCommittedBeforeThrow);
            WorkflowStepResult committed = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(committedPort)).AdvanceAsync(
                    secureBootReadbackCommittedBeforeThrow.Facade,
                    secureBootReadbackCommittedBeforeThrow.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(committed.Succeeded &&
                committed.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(committedPort.ReadbackCount == 1);
            Require(secureBootReadbackCommittedBeforeThrow.RecordCount ==
                recordCountBefore + 2);
            Require(secureBootReadbackCommittedBeforeThrow.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.TestSigningStarted));

            FakeSecurityRestorationPort freshPort =
                SecureBootDisabledReadbackPort(
                    secureBootReadbackCommittedBeforeThrow);
            ProductionProofExecutionOutcome duplicate =
                new ProductionReceiptStoreStepExecutor(freshPort).ExecuteAsync(
                    secureBootReadbackCommittedBeforeThrow.Facade,
                    ProductionProofWorkflowAction.ReadSecureBootDisabled,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!duplicate.Succeeded &&
                duplicate.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(freshPort.ReadbackCount == 0);
            Require(secureBootReadbackCommittedBeforeThrow.RecordCount ==
                recordCountBefore + 2);
        }

        using (TempReceiptScope secureBootWrongAction = new())
        {
            AdvanceToBitLockerSuspendedReadback(
                secureBootWrongAction, inf, sys, cat);
            int recordCountBefore = secureBootWrongAction.RecordCount;
            ProductionProofExecutionOutcome stopped =
                new ProductionReceiptStoreStepExecutor().ExecuteAsync(
                    secureBootWrongAction.Facade,
                    ProductionProofWorkflowAction.RequestSecureBootDisable,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(secureBootWrongAction.RecordCount == recordCountBefore);
            Require(secureBootWrongAction.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.BitLockerSuspendedReadback));
        }

        using (TempReceiptScope secureBootPreWriteFailure = new())
        {
            AdvanceToSecureBootStarted(
                secureBootPreWriteFailure, inf, sys, cat);
            int recordCountBefore = secureBootPreWriteFailure.RecordCount;
            secureBootPreWriteFailure.Store.CrashPoint =
                AtomicWriteCrashPoint.BeforeTempCreate;
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor());
            WorkflowStepResult stopped = driver.AdvanceAsync(
                secureBootPreWriteFailure.Facade,
                secureBootPreWriteFailure.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.StateUnavailable &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(secureBootPreWriteFailure.RecordCount == recordCountBefore);
            Require(secureBootPreWriteFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.SecureBootStarted));

            WorkflowStepResult recovered = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor()).AdvanceAsync(
                    secureBootPreWriteFailure.Facade,
                    secureBootPreWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(recovered.Succeeded &&
                recovered.Stop == ProductionProofAdvanceStop.PhysicalActionRequired);
            Require(secureBootPreWriteFailure.RecordCount == recordCountBefore + 2);
            RecoverySnapshot recoveredState =
                secureBootPreWriteFailure.Facade.Verify();
            Require(recoveredState.Phase ==
                nameof(ProductionProofWorkflowPhase.SecureBootCompleted));

            FakeSecurityRestorationPort waitingPort =
                SecureBootDisabledReadbackPort(
                    secureBootPreWriteFailure,
                    pass: false);
            WorkflowStepResult freshWaiting = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(waitingPort)).AdvanceAsync(
                    secureBootPreWriteFailure.Facade,
                    recoveredState,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(freshWaiting.Succeeded &&
                freshWaiting.Stop == ProductionProofAdvanceStop.PhysicalActionRequired);
            Require(waitingPort.ReadbackCount == 1);
            Require(secureBootPreWriteFailure.RecordCount == recordCountBefore + 2);

            secureBootPreWriteFailure.Store.CrashPoint =
                AtomicWriteCrashPoint.BeforeTempCreate;
            FakeSecurityRestorationPort completionFailurePort =
                SecureBootDisabledReadbackPort(secureBootPreWriteFailure);
            WorkflowStepResult completionFailure = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(completionFailurePort)).AdvanceAsync(
                    secureBootPreWriteFailure.Facade,
                    secureBootPreWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!completionFailure.Succeeded &&
                completionFailure.Reason == OperatorReason.StateUnavailable &&
                completionFailure.Stop ==
                    ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(completionFailurePort.ReadbackCount == 1);
            Require(secureBootPreWriteFailure.RecordCount == recordCountBefore + 2);
            Require(secureBootPreWriteFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.SecureBootCompleted));

            FakeSecurityRestorationPort freshCompletionPort =
                SecureBootDisabledReadbackPort(secureBootPreWriteFailure);
            WorkflowStepResult completed = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(freshCompletionPort)).AdvanceAsync(
                    secureBootPreWriteFailure.Facade,
                    secureBootPreWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(completed.Succeeded &&
                completed.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(freshCompletionPort.ReadbackCount == 1);
            Require(secureBootPreWriteFailure.RecordCount == recordCountBefore + 4);
            Require(secureBootPreWriteFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.SecureBootOffReadback));
        }

        using (TempReceiptScope secureBootCommittedBeforeThrow = new())
        {
            AdvanceToSecureBootStarted(
                secureBootCommittedBeforeThrow, inf, sys, cat);
            int recordCountBefore = secureBootCommittedBeforeThrow.RecordCount;
            secureBootCommittedBeforeThrow.Store.CrashPoint =
                AtomicWriteCrashPoint.AfterCommitAtomicRename;
            WorkflowStepResult committed = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor()).AdvanceAsync(
                    secureBootCommittedBeforeThrow.Facade,
                    secureBootCommittedBeforeThrow.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(committed.Succeeded &&
                committed.Stop == ProductionProofAdvanceStop.PhysicalActionRequired);
            Require(secureBootCommittedBeforeThrow.RecordCount ==
                recordCountBefore + 2);
            RecoverySnapshot committedState =
                secureBootCommittedBeforeThrow.Facade.Verify();
            Require(committedState.Phase ==
                nameof(ProductionProofWorkflowPhase.SecureBootCompleted));

            secureBootCommittedBeforeThrow.Store.CrashPoint =
                AtomicWriteCrashPoint.AfterCommitAtomicRename;
            FakeSecurityRestorationPort completionPort =
                SecureBootDisabledReadbackPort(secureBootCommittedBeforeThrow);
            WorkflowStepResult reconciled = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(completionPort)).AdvanceAsync(
                    secureBootCommittedBeforeThrow.Facade,
                    committedState,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(reconciled.Succeeded &&
                reconciled.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(completionPort.ReadbackCount == 1);
            Require(secureBootCommittedBeforeThrow.RecordCount ==
                recordCountBefore + 4);
            RecoverySnapshot reconciledState =
                secureBootCommittedBeforeThrow.Facade.Verify();
            Require(reconciledState.Phase ==
                nameof(ProductionProofWorkflowPhase.SecureBootOffReadback));
            Require(ProductionProofWorkflowDispatch.Select(reconciledState).Action ==
                ProductionProofWorkflowAction.ReadSecureBootDisabled);
        }

        using (TempReceiptScope wrongAction = new())
        {
            AdvanceToBitLockerStarted(wrongAction, inf, sys, cat);
            FakeSecurityRestorationPort wrongActionPort =
                BitLockerSuspendedReadbackPort(wrongAction);
            int recordCountBefore = wrongAction.RecordCount;
            ProductionProofExecutionOutcome stopped =
                new ProductionReceiptStoreStepExecutor(wrongActionPort).ExecuteAsync(
                    wrongAction.Facade,
                    ProductionProofWorkflowAction.ReadBitLockerSuspended,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(wrongActionPort.ReadbackCount == 0);
            Require(wrongAction.RecordCount == recordCountBefore);
        }

        using (TempReceiptScope evidenceFailure = new())
        {
            AdvanceToBitLockerSuspendedReadback(evidenceFailure, inf, sys, cat);
            FakeSecurityRestorationPort evidenceFailurePort = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('a', 64)),
                new SecurityRestorationReadback(
                    true,
                    Wvac.ProtectedReceipts.SelfTests
                        .SecurityReadbackForOperatorSelfTest(
                            "bitlocker-suspended",
                            pass: false,
                            manifest: evidenceFailure.Facade.ReadManifest())));
            int recordCountBefore = evidenceFailure.RecordCount;
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(evidenceFailurePort))
                .AdvanceAsync(
                    evidenceFailure.Facade,
                    evidenceFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.EvidenceGateFailed &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(evidenceFailurePort.ReadbackCount == 1);
            Require(evidenceFailure.RecordCount == recordCountBefore);
            Require(evidenceFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.BitLockerSuspendedReadback));
        }

        using (TempReceiptScope bootDrift = new())
        {
            AdvanceToBitLockerSuspendedReadback(bootDrift, inf, sys, cat);
            FakeSecurityRestorationPort bootDriftPort = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('a', 64)),
                new SecurityRestorationReadback(
                    true,
                    Wvac.ProtectedReceipts.SelfTests
                        .SecurityReadbackForOperatorSelfTest(
                            "bitlocker-suspended",
                            bootTimeOverride: "2026-08-22T00:01:00Z",
                            manifest: bootDrift.Facade.ReadManifest())));
            int recordCountBefore = bootDrift.RecordCount;
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(bootDriftPort)).AdvanceAsync(
                    bootDrift.Facade,
                    bootDrift.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(bootDriftPort.ReadbackCount == 1);
            Require(bootDrift.RecordCount == recordCountBefore);
        }

        using (TempReceiptScope volumeDrift = new())
        {
            AdvanceToBitLockerSuspendedReadback(volumeDrift, inf, sys, cat);
            FakeSecurityRestorationPort volumeDriftPort = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('a', 64)),
                new SecurityRestorationReadback(
                    true,
                    Wvac.ProtectedReceipts.SelfTests
                        .SecurityReadbackForOperatorSelfTest(
                            "bitlocker-suspended",
                            manifest: volumeDrift.Facade.ReadManifest(),
                            bitLockerVolumeIdentitySha256: new string('f', 64))));
            int recordCountBefore = volumeDrift.RecordCount;
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(volumeDriftPort)).AdvanceAsync(
                    volumeDrift.Facade,
                    volumeDrift.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(volumeDriftPort.ReadbackCount == 1);
            Require(volumeDrift.RecordCount == recordCountBefore);
        }

        using (TempReceiptScope readbackPreWriteFailure = new())
        {
            AdvanceToBitLockerSuspendedReadback(
                readbackPreWriteFailure, inf, sys, cat);
            int recordCountBefore = readbackPreWriteFailure.RecordCount;
            readbackPreWriteFailure.Store.CrashPoint =
                AtomicWriteCrashPoint.BeforeTempCreate;
            FakeSecurityRestorationPort firstPort =
                BitLockerSuspendedReadbackPort(readbackPreWriteFailure);
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(firstPort)).AdvanceAsync(
                    readbackPreWriteFailure.Facade,
                    readbackPreWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.StateUnavailable &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(firstPort.ReadbackCount == 1);
            Require(readbackPreWriteFailure.RecordCount == recordCountBefore);
            Require(readbackPreWriteFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.BitLockerSuspendedReadback));

            FakeSecurityRestorationPort freshPort =
                BitLockerSuspendedReadbackPort(readbackPreWriteFailure);
            WorkflowStepResult recovered = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(freshPort)).AdvanceAsync(
                    readbackPreWriteFailure.Facade,
                    readbackPreWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(recovered.Succeeded &&
                recovered.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(freshPort.ReadbackCount == 1);
            Require(readbackPreWriteFailure.RecordCount == recordCountBefore + 2);
            Require(readbackPreWriteFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.SecureBootStarted));
        }

        using (TempReceiptScope readbackCommittedBeforeThrow = new())
        {
            AdvanceToBitLockerSuspendedReadback(
                readbackCommittedBeforeThrow, inf, sys, cat);
            int recordCountBefore = readbackCommittedBeforeThrow.RecordCount;
            readbackCommittedBeforeThrow.Store.CrashPoint =
                AtomicWriteCrashPoint.AfterCommitAtomicRename;
            FakeSecurityRestorationPort committedPort =
                BitLockerSuspendedReadbackPort(readbackCommittedBeforeThrow);
            WorkflowStepResult committed = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(committedPort)).AdvanceAsync(
                    readbackCommittedBeforeThrow.Facade,
                    readbackCommittedBeforeThrow.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(committed.Succeeded &&
                committed.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(committedPort.ReadbackCount == 1);
            Require(readbackCommittedBeforeThrow.RecordCount ==
                recordCountBefore + 2);
            RecoverySnapshot committedState =
                readbackCommittedBeforeThrow.Facade.Verify();
            Require(committedState.Phase ==
                nameof(ProductionProofWorkflowPhase.SecureBootStarted));

            FakeSecurityRestorationPort freshPort =
                BitLockerSuspendedReadbackPort(readbackCommittedBeforeThrow);
            WorkflowStepResult freshNext = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(freshPort)).AdvanceAsync(
                    readbackCommittedBeforeThrow.Facade,
                    committedState,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(freshNext.Succeeded &&
                freshNext.Stop == ProductionProofAdvanceStop.PhysicalActionRequired);
            Require(freshPort.ReadbackCount == 0);
            Require(readbackCommittedBeforeThrow.RecordCount ==
                recordCountBefore + 4);
            Require(readbackCommittedBeforeThrow.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.SecureBootCompleted));
        }

        using (TempReceiptScope preWriteFailure = new())
        {
            AdvanceToBitLockerStarted(preWriteFailure, inf, sys, cat);
            int recordCountBefore = preWriteFailure.RecordCount;
            preWriteFailure.Store.CrashPoint =
                AtomicWriteCrashPoint.BeforeTempCreate;
            FakeBitLockerSuspensionPort firstPort = new();
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(firstPort)).AdvanceAsync(
                    preWriteFailure.Facade,
                    preWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.StateUnavailable &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(firstPort.SuspendCount == 0 && firstPort.ReadbackCount == 0);
            Require(preWriteFailure.RecordCount == recordCountBefore);
            Require(preWriteFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.BitLockerStarted));

            FakeBitLockerSuspensionPort freshPort = new();
            WorkflowStepResult recovered = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(freshPort)).AdvanceAsync(
                    preWriteFailure.Facade,
                    preWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(recovered.Succeeded);
            Require(freshPort.SuspendCount == 1 && freshPort.ReadbackCount == 0);
            Require(preWriteFailure.RecordCount == recordCountBefore + 4);
        }

        using (TempReceiptScope startedCommittedBeforeThrow = new())
        {
            AdvanceToBitLockerStarted(startedCommittedBeforeThrow, inf, sys, cat);
            int recordCountBefore = startedCommittedBeforeThrow.RecordCount;
            startedCommittedBeforeThrow.Store.CrashPoint =
                AtomicWriteCrashPoint.AfterCommitAtomicRename;
            FakeBitLockerSuspensionPort firstPort = new();
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(firstPort)).AdvanceAsync(
                    startedCommittedBeforeThrow.Facade,
                    startedCommittedBeforeThrow.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(firstPort.SuspendCount == 0 && firstPort.ReadbackCount == 0);
            Require(startedCommittedBeforeThrow.RecordCount == recordCountBefore + 2);
            Require(startedCommittedBeforeThrow.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.BitLockerCompleted));

            FakeBitLockerSuspensionPort freshPort = new(
                readback: new BitLockerSuspensionReadback(
                    BitLockerSuspensionReadbackState.ProtectionOff,
                    new string('c', 64)));
            WorkflowStepResult recovered = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(freshPort)).AdvanceAsync(
                    startedCommittedBeforeThrow.Facade,
                    startedCommittedBeforeThrow.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(recovered.Succeeded);
            Require(freshPort.SuspendCount == 0 && freshPort.ReadbackCount == 1);
            Require(startedCommittedBeforeThrow.RecordCount == recordCountBefore + 4);
        }

        using (TempReceiptScope ambiguousProcess = new())
        {
            AdvanceToBitLockerStarted(ambiguousProcess, inf, sys, cat);
            int recordCountBefore = ambiguousProcess.RecordCount;
            FakeBitLockerSuspensionPort firstPort = new(
                observation: new BitLockerSuspensionObservation(
                    BitLockerSuspensionInvocation.OutcomeUnknown,
                    null,
                    new string('d', 64)));
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(firstPort)).AdvanceAsync(
                    ambiguousProcess.Facade,
                    ambiguousProcess.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Reason == OperatorReason.StateUnavailable &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(firstPort.SuspendCount == 1 && firstPort.ReadbackCount == 0);
            Require(ambiguousProcess.RecordCount == recordCountBefore + 2);
            Require(ambiguousProcess.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.BitLockerCompleted));

            FakeBitLockerSuspensionPort freshPort = new(
                readback: new BitLockerSuspensionReadback(
                    BitLockerSuspensionReadbackState.ProtectionOff,
                    new string('e', 64)));
            WorkflowStepResult recovered = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(freshPort)).AdvanceAsync(
                    ambiguousProcess.Facade,
                    ambiguousProcess.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(recovered.Succeeded);
            Require(freshPort.SuspendCount == 0 && freshPort.ReadbackCount == 1);
            Require(ambiguousProcess.RecordCount == recordCountBefore + 4);
        }

        using (TempReceiptScope completionPreWriteFailure = new())
        {
            AdvanceToBitLockerStarted(completionPreWriteFailure, inf, sys, cat);
            int recordCountBefore = completionPreWriteFailure.RecordCount;
            FakeBitLockerSuspensionPort firstPort = new(
                beforeExecute: () => completionPreWriteFailure.Store.CrashPoint =
                    AtomicWriteCrashPoint.BeforeTempCreate);
            WorkflowStepResult stopped = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(firstPort)).AdvanceAsync(
                    completionPreWriteFailure.Facade,
                    completionPreWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(!stopped.Succeeded &&
                stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(firstPort.SuspendCount == 1 && firstPort.ReadbackCount == 0);
            Require(completionPreWriteFailure.RecordCount == recordCountBefore + 2);
            Require(completionPreWriteFailure.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.BitLockerCompleted));

            FakeBitLockerSuspensionPort freshPort = new(
                readback: new BitLockerSuspensionReadback(
                    BitLockerSuspensionReadbackState.ProtectionOff,
                    new string('f', 64)));
            WorkflowStepResult recovered = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(freshPort)).AdvanceAsync(
                    completionPreWriteFailure.Facade,
                    completionPreWriteFailure.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(recovered.Succeeded);
            Require(freshPort.SuspendCount == 0 && freshPort.ReadbackCount == 1);
            Require(completionPreWriteFailure.RecordCount == recordCountBefore + 4);
        }

        using (TempReceiptScope completionCommittedBeforeThrow = new())
        {
            AdvanceToBitLockerStarted(completionCommittedBeforeThrow, inf, sys, cat);
            int recordCountBefore = completionCommittedBeforeThrow.RecordCount;
            FakeBitLockerSuspensionPort committedPort = new(
                beforeExecute: () => completionCommittedBeforeThrow.Store.CrashPoint =
                    AtomicWriteCrashPoint.AfterCommitAtomicRename);
            WorkflowStepResult committed = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(committedPort)).AdvanceAsync(
                    completionCommittedBeforeThrow.Facade,
                    completionCommittedBeforeThrow.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(committed.Succeeded &&
                committed.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(committedPort.SuspendCount == 1 &&
                committedPort.ReadbackCount == 0);
            Require(completionCommittedBeforeThrow.RecordCount ==
                recordCountBefore + 4);
            Require(completionCommittedBeforeThrow.Facade.Verify().Phase ==
                nameof(ProductionProofWorkflowPhase.BitLockerSuspendedReadback));
        }
    }

    private static void ProductionInstallWindowDriverIntegrationTests()
    {
        byte[] inf = Encoding.UTF8.GetBytes("install-window-test-inf");
        byte[] sys = Encoding.UTF8.GetBytes("install-window-test-sys");
        byte[] cat = Encoding.UTF8.GetBytes("install-window-test-cat");
        using TempReceiptScope scope = new();
        AdvanceToInstallWindowStart(scope, inf, sys, cat);

        var factory = new FakeInstallWindowSessionFactory();
        WorkflowStepResult result = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(factory)).AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot after = scope.Facade.Verify();
        Require(result.Succeeded &&
            result.Stop == ProductionProofAdvanceStop.StepBoundary &&
            after.Phase == nameof(ProductionProofWorkflowPhase.Trials) &&
            after.InstallWindowStarted && after.InstallWindowCompleted &&
            after.EndpointSelectorAssetPresent &&
            after.JournalEndpointSelectorSha256 is not null);
        Require(factory.OpenCount == 1 && factory.Session is not null &&
            factory.Session.StartCount == 1 &&
            factory.Session.RootCount == 1 &&
            factory.Session.PackagePreflightCount == 1 &&
            factory.Session.PackageCount == 1 &&
            factory.Session.PostProbeCount == 2 &&
            factory.Session.DiagnosticCount == 2 &&
            factory.Session.ObserverCompleteCount == 1 &&
            factory.Session.SelftestCount == 1 &&
            !factory.Session.AbortCalled);

        using TempReceiptScope rootFailure = new();
        AdvanceToInstallWindowStart(rootFailure, inf, sys, cat);
        var rootFailureFactory = new FakeInstallWindowSessionFactory(
            rootFailure: true);
        WorkflowStepResult rootFailureResult = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(rootFailureFactory)).AdvanceAsync(
                rootFailure.Facade,
                rootFailure.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot rootFailureAfter = rootFailure.Facade.Verify();
        Require(!rootFailureResult.Succeeded &&
            rootFailureAfter.Phase ==
                nameof(ProductionProofWorkflowPhase.Rollback) &&
            rootFailureAfter.FailureRecorded &&
            rootFailureFactory.Session is not null &&
            rootFailureFactory.Session.RootCount == 1 &&
            rootFailureFactory.Session.PackageCount == 0 &&
            rootFailureFactory.Session.AbortCalled);

        using TempReceiptScope missingPackageSelector = new();
        AdvanceToInstallWindowStart(missingPackageSelector, inf, sys, cat);
        var missingSelectorFactory = new FakeInstallWindowSessionFactory(
            packageSelectorMissing: true);
        WorkflowStepResult missingSelectorResult = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(missingSelectorFactory)).AdvanceAsync(
                missingPackageSelector.Facade,
                missingPackageSelector.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot missingSelectorAfter = missingPackageSelector.Facade.Verify();
        Require(!missingSelectorResult.Succeeded &&
            missingSelectorAfter.Phase ==
                nameof(ProductionProofWorkflowPhase.Rollback) &&
            !missingSelectorAfter.FailureRecorded &&
            missingSelectorFactory.Session is not null &&
            missingSelectorFactory.Session.RootCount == 1 &&
            missingSelectorFactory.Session.PackageCount == 1 &&
            missingSelectorFactory.Session.PostProbeCount == 0 &&
            missingSelectorFactory.Session.AbortCalled);

        var rootRollback = new FakeRootDeviceRollbackPort(
            RootDeviceReconciledObservation());
        var packageRollback = new FakeDriverPackageRollbackPort(
            DriverPackageReconciledObservation());
        var rollbackDriver = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(
                rootRollback,
                packageRollback));
        WorkflowStepResult rootRollbackResult = rollbackDriver.AdvanceAsync(
            missingPackageSelector.Facade,
            missingPackageSelector.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(rootRollbackResult.Succeeded && rootRollback.CallCount == 1 &&
            packageRollback.CallCount == 0);
        WorkflowStepResult unavailableSelector = rollbackDriver.AdvanceAsync(
            missingPackageSelector.Facade,
            missingPackageSelector.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot unavailableAfter = missingPackageSelector.Facade.Verify();
        RecoveryMutationSnapshot packageMutation = unavailableAfter.Mutations.Single(
            mutation => mutation.ForwardId == "install-driver-package");
        Require(!unavailableSelector.Succeeded &&
            unavailableSelector.Stop == ProductionProofAdvanceStop.FirstFailure &&
            unavailableAfter.Phase == nameof(ProductionProofWorkflowPhase.Rollback) &&
            unavailableAfter.FailureRecorded &&
            packageMutation.Active && !packageMutation.SelectorPresent &&
            packageMutation.RollbackAttempted &&
            !packageMutation.RollbackAttemptPending &&
            packageRollback.CallCount == 0);

        using TempReceiptScope packagePreflightFailure = new();
        AdvanceToInstallWindowStart(packagePreflightFailure, inf, sys, cat);
        var preflightFailureFactory = new FakeInstallWindowSessionFactory(
            packagePreflightFailure: true);
        WorkflowStepResult preflightFailureResult = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(preflightFailureFactory)).AdvanceAsync(
                packagePreflightFailure.Facade,
                packagePreflightFailure.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot preflightFailureAfter = packagePreflightFailure.Facade.Verify();
        Require(!preflightFailureResult.Succeeded &&
            preflightFailureAfter.Phase ==
                nameof(ProductionProofWorkflowPhase.Rollback) &&
            preflightFailureAfter.ActiveMutationIds.Contains(
                "create-root-device", StringComparer.Ordinal) &&
            !preflightFailureAfter.ActiveMutationIds.Contains(
                "install-driver-package", StringComparer.Ordinal) &&
            preflightFailureFactory.Session is not null &&
            preflightFailureFactory.Session.PackagePreflightCount == 1 &&
            preflightFailureFactory.Session.PackageCount == 0 &&
            preflightFailureFactory.Session.AbortCalled);

        using TempReceiptScope uncertainDrain = new();
        AdvanceToInstallWindowStart(uncertainDrain, inf, sys, cat);
        var uncertainSafety = new ProductionEphemeralProcessSafetyState();
        var uncertainRootRollback = new FakeRootDeviceRollbackPort(
            RootDeviceReconciledObservation());
        var uncertainFactory = new FakeInstallWindowSessionFactory(
            rootFailure: true,
            drainSucceeds: false);
        var uncertainDriver = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(
                uncertainRootRollback,
                uncertainFactory,
                uncertainSafety));
        WorkflowStepResult uncertainInstall = uncertainDriver.AdvanceAsync(
            uncertainDrain.Facade,
            uncertainDrain.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!uncertainInstall.Succeeded &&
            uncertainSafety.Read().ProcessMayBeAlive &&
            uncertainRootRollback.CallCount == 0);
        WorkflowStepResult blockedRollback = uncertainDriver.AdvanceAsync(
            uncertainDrain.Facade,
            uncertainDrain.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!blockedRollback.Succeeded &&
            blockedRollback.Stop ==
                ProductionProofAdvanceStop.AppendFailureNoRetry &&
            uncertainRootRollback.CallCount == 0);
    }

    private static void ProductionRunOneTrialDriverIntegrationTests()
    {
        using (TempReceiptScope scope = CreateTrialsScope("success"))
        {
            var factory = new FakeTrialSessionFactory();
            ProductionProofExecutionOutcome outcome = RunOneTrial(scope, factory);
            RecoverySnapshot after = scope.Facade.Verify();
            Require(outcome.Succeeded &&
                outcome.Stop == ProductionProofAdvanceStop.TrialBoundary &&
                after.Phase == nameof(ProductionProofWorkflowPhase.Trials) &&
                after.TrialIndex == 1 && after.TrialStep == 0 &&
                !after.Aborted && !after.FailureRecorded &&
                factory.OpenCount == 1 &&
                factory.Session is { StartCount: 1, VerifyCount: 1,
                    ObserverCompleteCount: 1, AbortCalled: false });
        }

        using (TempReceiptScope scope = CreateTrialsScope("verify-failure"))
        {
            var factory = new FakeTrialSessionFactory(verifyPass: false);
            ProductionProofExecutionOutcome outcome = RunOneTrial(scope, factory);
            RecoverySnapshot after = scope.Facade.Verify();
            Require(!outcome.Succeeded && after.Aborted &&
                after.RestorationRequired && after.TrialIndex == 0 &&
                after.TrialStep == 1 && factory.Session is
                    { StartCount: 1, VerifyCount: 1,
                      ObserverCompleteCount: 0, AbortCalled: true });
            Require(ProductionProofWorkflowDispatch.Select(after).Action !=
                ProductionProofWorkflowAction.RunOneTrial);
        }

        using (TempReceiptScope scope = CreateTrialsScope("drain-uncertain"))
        {
            var safety = new ProductionEphemeralProcessSafetyState();
            var factory = new FakeTrialSessionFactory(
                throwOnVerify: true,
                drainSucceeds: false);
            ProductionProofExecutionOutcome outcome = RunOneTrial(
                scope,
                factory,
                safety);
            Require(!outcome.Succeeded && scope.Facade.Verify().Aborted &&
                safety.Read().ProcessMayBeAlive);
            ProductionProofExecutionOutcome blocked =
                new ProductionReceiptStoreStepExecutor(factory, safety)
                    .ExecuteAsync(
                        scope.Facade,
                        ProductionProofWorkflowAction.RunOneTrial,
                        CancellationToken.None).GetAwaiter().GetResult();
            Require(!blocked.Succeeded &&
                blocked.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry &&
                factory.OpenCount == 1);
        }

        using (TempReceiptScope scope = CreateTrialsScope("commit-replay"))
        {
            Action crash = () => scope.Store.CrashPoint =
                AtomicWriteCrashPoint.AfterCommitAtomicRename;
            var factory = new FakeTrialSessionFactory(
                beforeReadyReturn: crash,
                beforeVerifyReturn: crash,
                beforeObserverReturn: crash);
            ProductionProofExecutionOutcome outcome = RunOneTrial(scope, factory);
            RecoverySnapshot after = scope.Facade.Verify();
            Require(outcome.Succeeded &&
                outcome.Stop == ProductionProofAdvanceStop.TrialBoundary &&
                after.TrialIndex == 1 && after.TrialStep == 0 &&
                !after.FailureRecorded && !after.Aborted);
        }
    }

    private static TempReceiptScope CreateTrialsScope(string label)
    {
        byte[] inf = Encoding.UTF8.GetBytes($"trial-{label}-inf");
        byte[] sys = Encoding.UTF8.GetBytes($"trial-{label}-sys");
        byte[] cat = Encoding.UTF8.GetBytes($"trial-{label}-cat");
        TempReceiptScope scope = new();
        try
        {
            AdvanceToInstallWindowStart(scope, inf, sys, cat);
            WorkflowStepResult install = new ProductionProofWorkflowDriver(
                new ProductionReceiptStoreStepExecutor(
                    new FakeInstallWindowSessionFactory())).AdvanceAsync(
                        scope.Facade,
                        scope.Facade.Verify(),
                        CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot state = scope.Facade.Verify();
            Require(install.Succeeded &&
                state.Phase == nameof(ProductionProofWorkflowPhase.Trials) &&
                state.TrialIndex == 0 && state.TrialStep == 0 &&
                ProductionProofWorkflowDispatch.Select(state).Action ==
                    ProductionProofWorkflowAction.RunOneTrial);
            return scope;
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    private static ProductionProofExecutionOutcome RunOneTrial(
        TempReceiptScope scope,
        FakeTrialSessionFactory factory,
        ProductionEphemeralProcessSafetyState? safety = null) =>
        new ProductionReceiptStoreStepExecutor(
            factory,
            safety ?? new ProductionEphemeralProcessSafetyState()).ExecuteAsync(
                scope.Facade,
                ProductionProofWorkflowAction.RunOneTrial,
                CancellationToken.None).GetAwaiter().GetResult();

    private static void AdvanceToInstallWindowStart(
        TempReceiptScope scope,
        byte[] inf,
        byte[] sys,
        byte[] cat)
    {
        AdvanceToTestSigningOnReadback(scope, inf, sys, cat);
        WorkflowStepResult readback = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(
                TestSigningEnabledReadbackPort(scope))).AdvanceAsync(
                    scope.Facade,
                    scope.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
        Require(readback.Succeeded && scope.Facade.Verify().Phase ==
            nameof(ProductionProofWorkflowPhase.InstallWindowStart));
    }

    private static void AdvanceToBitLockerStarted(
        TempReceiptScope scope,
        byte[] inf,
        byte[] sys,
        byte[] cat)
    {
        PreparePreSecurityReadbackScope(scope, inf, sys, cat);
        WorkflowStepResult baseline = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(
                PreSecurityReadbackPort(scope))).AdvanceAsync(
                    scope.Facade,
                    scope.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
        Require(baseline.Succeeded);
        Require(scope.Facade.Verify().Phase ==
            nameof(ProductionProofWorkflowPhase.BitLockerStarted));
    }

    private static void AdvanceToBitLockerSuspendedReadback(
        TempReceiptScope scope,
        byte[] inf,
        byte[] sys,
        byte[] cat)
    {
        AdvanceToBitLockerStarted(scope, inf, sys, cat);
        FakeBitLockerSuspensionPort port = new();
        WorkflowStepResult suspended = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(port)).AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        Require(suspended.Succeeded &&
            suspended.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(port.SuspendCount == 1 && port.ReadbackCount == 0);
        Require(scope.Facade.Verify().Phase ==
            nameof(ProductionProofWorkflowPhase.BitLockerSuspendedReadback));
    }

    private static FakeSecurityRestorationPort BitLockerSuspendedReadbackPort(
        TempReceiptScope scope) => new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('a', 64)),
            new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests
                    .SecurityReadbackForOperatorSelfTest(
                        "bitlocker-suspended",
                        manifest: scope.Facade.ReadManifest())));

    private static void AdvanceToSecureBootStarted(
        TempReceiptScope scope,
        byte[] inf,
        byte[] sys,
        byte[] cat)
    {
        AdvanceToBitLockerSuspendedReadback(scope, inf, sys, cat);
        FakeSecurityRestorationPort port =
            BitLockerSuspendedReadbackPort(scope);
        WorkflowStepResult readback = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(port)).AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        Require(readback.Succeeded &&
            readback.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(port.ReadbackCount == 1 &&
            port.RestoreCount == 0 &&
            port.BitLockerRestoreCount == 0);
        Require(scope.Facade.Verify().Phase ==
            nameof(ProductionProofWorkflowPhase.SecureBootStarted));
    }

    private static void AdvanceToSecureBootOffReadback(
        TempReceiptScope scope,
        byte[] inf,
        byte[] sys,
        byte[] cat)
    {
        AdvanceToSecureBootStarted(scope, inf, sys, cat);
        WorkflowStepResult requested = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor()).AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        Require(requested.Succeeded &&
            requested.Stop == ProductionProofAdvanceStop.PhysicalActionRequired);
        FakeSecurityRestorationPort port = SecureBootDisabledReadbackPort(scope);
        WorkflowStepResult reconciled = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(port)).AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        Require(reconciled.Succeeded &&
            reconciled.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(port.ReadbackCount == 1);
        Require(scope.Facade.Verify().Phase ==
            nameof(ProductionProofWorkflowPhase.SecureBootOffReadback));
    }

    private static void AdvanceToTestSigningStarted(
        TempReceiptScope scope,
        byte[] inf,
        byte[] sys,
        byte[] cat)
    {
        AdvanceToSecureBootOffReadback(scope, inf, sys, cat);
        FakeSecurityRestorationPort port =
            SecureBootDisabledReadbackPort(scope);
        WorkflowStepResult readback = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(port)).AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        Require(readback.Succeeded &&
            readback.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(port.ReadbackCount == 1);
        Require(scope.Facade.Verify().Phase ==
            nameof(ProductionProofWorkflowPhase.TestSigningStarted));
    }

    private static void AdvanceToTestSigningCompleted(
        TempReceiptScope scope,
        byte[] inf,
        byte[] sys,
        byte[] cat)
    {
        AdvanceToTestSigningStarted(scope, inf, sys, cat);
        FakeSecurityRestorationPort port =
            SecureBootDisabledReadbackPort(scope);
        WorkflowStepResult started = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(port)).AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        Require(started.Succeeded &&
            started.Stop == ProductionProofAdvanceStop.RebootRequired);
        Require(port.TestSigningPrepareCount == 1 &&
            port.TestSigningExecuteCount == 1);
        Require(scope.Facade.Verify().Phase ==
            nameof(ProductionProofWorkflowPhase.TestSigningCompleted));
    }

    private static void AdvanceToTestSigningOnReadback(
        TempReceiptScope scope,
        byte[] inf,
        byte[] sys,
        byte[] cat)
    {
        AdvanceToTestSigningCompleted(scope, inf, sys, cat);
        FakeSecurityRestorationPort port =
            TestSigningEnabledReadbackPort(scope);
        WorkflowStepResult reconciled = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(port)).AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        Require(reconciled.Succeeded &&
            reconciled.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(port.ReadbackCount == 1);
        Require(scope.Facade.Verify().Phase ==
            nameof(ProductionProofWorkflowPhase.TestSigningOnReadback));
    }

    private static string PreSecurityVolumeIdentitySha256() =>
        Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                "pre-security")
            .GetProperty("bitLockerVolumeIdentitySha256")
            .GetString()!;

    private static JsonElement PreSecurityReadbackPayload(
        TempReceiptScope scope,
        bool pass = true) => Wvac.ProtectedReceipts.SelfTests
            .SecurityReadbackForOperatorSelfTest(
                "pre-security",
                pass,
                manifest: scope.Facade.ReadManifest());

    private static void PreparePreSecurityReadbackScope(
        TempReceiptScope scope,
        byte[] inf,
        byte[] sys,
        byte[] cat)
    {
        FakeSignedAssetsCreationPort signedAssetsPort = new(inf, sys, cat);
        ProductionProofWorkflowDriver driver = PrepareSignedAssetsScope(
            scope, inf, sys, cat, signedAssetsPort);
        WorkflowStepResult created = driver.AdvanceAsync(
            scope.Facade,
            scope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(created.Succeeded);
        WorkflowStepResult recorded = driver.AdvanceAsync(
            scope.Facade,
            scope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(recorded.Succeeded);
        Require(scope.Facade.Verify().Phase ==
            nameof(ProductionProofWorkflowPhase.PreSecurityReadback));
    }

    private static void WindowsSignedAssetsCreationPortPureTests()
    {
        byte[] inf = Encoding.UTF8.GetBytes("windows-port-source-inf");
        byte[] sys = Encoding.UTF8.GetBytes("windows-port-source-sys");
        byte[] cat = Encoding.UTF8.GetBytes("windows-port-source-cat");
        string top = Path.Combine(
            Path.GetTempPath(),
            $"Wvac.SignedAssetsPort.SelfTest.{Guid.NewGuid():N}");
        string packageRoot = Path.Combine(top, "Package");
        Directory.CreateDirectory(packageRoot);
        File.WriteAllBytes(Path.Combine(packageRoot, "VirtualAudioCable.inf"), inf);
        File.WriteAllBytes(Path.Combine(packageRoot, "wvac.sys"), sys);
        File.WriteAllBytes(Path.Combine(packageRoot, "wvac.cat"), cat);
        try
        {
            using (TempReceiptScope scope = new())
            {
                FakeSignedAssetsProcessSessionFactory factory = new();
                WindowsSignedAssetsCreationPort port = new(
                    factory,
                    new WindowsFixedFileIdentityReader(),
                    packageRoot);
                ProductionProofWorkflowDriver driver = PrepareSignedAssetsScope(
                    scope, inf, sys, cat, port);
                WorkflowStepResult result = driver.AdvanceAsync(
                    scope.Facade,
                    scope.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
                Require(result.Succeeded && result.Stop ==
                    ProductionProofAdvanceStop.StepBoundary);
                Require(factory.OpenCount == 1);
                Require(factory.Operations.SequenceEqual(
                [
                    FixedProcessOperation.SignRunCopySys,
                    FixedProcessOperation.RegenerateRunCopyCatalog,
                    FixedProcessOperation.SignRunCopyCatalog,
                    FixedProcessOperation.VerifyRunCopySysSignature,
                    FixedProcessOperation.VerifyRunCopyCatalogSignature,
                    FixedProcessOperation.VerifyRunCopySysCatalogMembership,
                    FixedProcessOperation.VerifyRunCopyInfCatalogMembership,
                ]));
                Require(factory.Disposed);
                Require(scope.Facade.Verify().SignedPackageAssetState == "present");
            }

            using (TempReceiptScope failed = new())
            {
                FakeSignedAssetsProcessSessionFactory factory = new(
                    failAt: FixedProcessOperation.SignRunCopyCatalog);
                WindowsSignedAssetsCreationPort port = new(
                    factory,
                    new WindowsFixedFileIdentityReader(),
                    packageRoot);
                ProductionProofWorkflowDriver driver = PrepareSignedAssetsScope(
                    failed, inf, sys, cat, port);
                WorkflowStepResult result = driver.AdvanceAsync(
                    failed.Facade,
                    failed.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
                Require(!result.Succeeded && result.Stop ==
                    ProductionProofAdvanceStop.FirstFailure);
                Require(factory.OpenCount == 1);
                Require(factory.Operations.SequenceEqual(
                [
                    FixedProcessOperation.SignRunCopySys,
                    FixedProcessOperation.RegenerateRunCopyCatalog,
                    FixedProcessOperation.SignRunCopyCatalog,
                ]));
                Require(failed.Facade.Verify().Phase ==
                    nameof(ProductionProofWorkflowPhase.Rollback));
            }

            using (TempReceiptScope unknown = new())
            {
                FakeSignedAssetsProcessSessionFactory factory = new(
                    uncertainAt: FixedProcessOperation.SignRunCopySys);
                WindowsSignedAssetsCreationPort port = new(
                    factory,
                    new WindowsFixedFileIdentityReader(),
                    packageRoot);
                ProductionProofWorkflowDriver driver = PrepareSignedAssetsScope(
                    unknown, inf, sys, cat, port);
                bool workspaceHeldAtSessionDispose = false;
                factory.OnDispose = () =>
                {
                    try
                    {
                        _ = unknown.Facade.Verify();
                    }
                    catch (ReceiptException exception) when (
                        exception.Reason == Wvac.ProtectedReceipts.Reason.ConcurrentAccess)
                    {
                        workspaceHeldAtSessionDispose = true;
                    }
                };
                WorkflowStepResult result = driver.AdvanceAsync(
                    unknown.Facade,
                    unknown.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
                Require(!result.Succeeded && result.Stop ==
                    ProductionProofAdvanceStop.AppendFailureNoRetry);
                Require(factory.Operations.SequenceEqual(
                    [FixedProcessOperation.SignRunCopySys]));
                Require(workspaceHeldAtSessionDispose);
                Require(factory.Disposed);
                Require(ProductionProofWorkflowDispatch.Select(unknown.Facade.Verify()).Action ==
                    ProductionProofWorkflowAction.ReconcileStartedSignedAssets);
            }
        }
        finally
        {
            string full = Path.GetFullPath(top);
            string tempPrefix = Path.GetFullPath(Path.GetTempPath())
                .TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (!full.StartsWith(tempPrefix, StringComparison.OrdinalIgnoreCase) ||
                !Path.GetFileName(full).StartsWith(
                    "Wvac.SignedAssetsPort.SelfTest.",
                    StringComparison.Ordinal))
            {
                throw new InvalidOperationException();
            }
            Directory.Delete(full, recursive: true);
        }
    }

    private static void WindowsCertificateCreationPortPureTests()
    {
        using TempReceiptScope scope = new();
        InitializeReceipt(scope, out _);
        StoredManifest manifest = scope.Facade.ReadManifest();
        var clock = new FakeCertificateCreationClock(
            DateTimeOffset.Parse(
                "2026-08-28T01:02:03Z",
                System.Globalization.CultureInfo.InvariantCulture));
        FakeCertificateCreationNativeApi native = new(
            [
                AbsentCertificateRealization(),
                CompleteCertificateRealization(),
            ]);
        WindowsCertificateCreationPort port = new(native, clock);

        CertificateCreationObservation completed =
            port.CreateOnceAndReadBack(manifest);
        Require(completed.Complete);
        Require(native.Calls.SequenceEqual(
            ["read", "create-My", "add-Root", "add-TrustedPublisher", "read"],
            StringComparer.Ordinal));
        Require(native.NotBefore == clock.UtcNow.AddMinutes(-5));
        Require(native.NotAfter - native.NotBefore == TimeSpan.FromDays(2));
        Require(completed.ToString() == nameof(CertificateCreationObservation));

        FakeCertificateCreationNativeApi preexisting = new(
            [PartialCertificateRealization()]);
        CertificateCreationObservation rejected =
            new WindowsCertificateCreationPort(preexisting, clock)
                .CreateOnceAndReadBack(manifest);
        Require(rejected.State == CertificateCreationReadbackState.Unknown);
        Require(preexisting.Calls.SequenceEqual(["read"], StringComparer.Ordinal));

        FakeCertificateCreationNativeApi failed = new(
            [
                AbsentCertificateRealization(),
                PartialCertificateRealization(),
            ],
            throwOn: "add-Root");
        CertificateCreationObservation partial =
            new WindowsCertificateCreationPort(failed, clock)
                .CreateOnceAndReadBack(manifest);
        Require(partial.State == CertificateCreationReadbackState.Partial);
        Require(failed.Calls.SequenceEqual(
            ["read", "create-My", "add-Root", "read"],
            StringComparer.Ordinal));

        FakeCertificateCreationNativeApi preCommitFailure = new(
            [
                AbsentCertificateRealization(),
                AbsentCertificateRealization(),
            ],
            throwOn: "create-My");
        CertificateCreationObservation unchanged =
            new WindowsCertificateCreationPort(preCommitFailure, clock)
                .CreateOnceAndReadBack(manifest);
        Require(unchanged.State == CertificateCreationReadbackState.Partial);
        Require(preCommitFailure.Calls.SequenceEqual(
            ["read", "create-My", "read"],
            StringComparer.Ordinal));

        FakeCertificateCreationNativeApi recovery = new(
            [CompleteCertificateRealization()]);
        CertificateCreationObservation recovered =
            new WindowsCertificateCreationPort(recovery, clock).ReadBack(manifest);
        Require(recovered.Complete);
        Require(recovery.Calls.SequenceEqual(["read"], StringComparer.Ordinal));
    }

    private static void ProductionRootDeviceRollbackDriverIntegrationTests()
    {
        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeRootDeviceRollbackPort port = new(RootDeviceReconciledObservation());
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            AdvanceToRootDeviceRollback(scope, driver);
            RecoverySnapshot beforeRollback = scope.Facade.Verify();
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult rolledBack = driver.AdvanceAsync(
                scope.Facade,
                beforeRollback,
                CancellationToken.None).GetAwaiter().GetResult();

            Require(rolledBack.Succeeded);
            Require(rolledBack.Reason == OperatorReason.Ok);
            Require(rolledBack.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(port.CallCount == 1);
            RecoverySnapshot after = scope.Facade.Verify();
            Require(!after.ActiveMutationIds.Contains(
                "create-root-device",
                StringComparer.Ordinal));
            Require(after.PendingRollbackAttempts.Count == 0);
            Require(scope.RecordCount == recordCountBefore + 2);
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.RollbackDriverPackage);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeRootDeviceNativeApi absentNative = new(
                [new RootDeviceNativeReadback(RootDeviceReadbackState.Absent, 433)],
                new RootDeviceNativeRemoval(
                    RootDeviceRollbackInvocation.OutcomeUnknown,
                    Win32ErrorCode: null,
                    RebootRequired: false));
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(
                    new WindowsRootDeviceRollbackPort(absentNative)));
            AdvanceToRootDeviceRollback(scope, driver);

            WorkflowStepResult rolledBack = driver.AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(rolledBack.Succeeded);
            Require(absentNative.ReadCount == 1);
            Require(absentNative.RemoveCount == 0);
            RecoverySnapshot after = scope.Facade.Verify();
            Require(!after.ActiveMutationIds.Contains(
                "create-root-device",
                StringComparer.Ordinal));
            Require(after.PendingRollbackAttempts.Count == 0);
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.RollbackDriverPackage);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeRootDeviceRollbackPort port = new(RootDeviceReconciledObservation());
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            AdvanceToRootDeviceRollback(scope, driver);
            int recordCountBefore = scope.RecordCount;
            scope.Store.CrashPoint = AtomicWriteCrashPoint.AfterAtomicRename;

            WorkflowStepResult stopped = driver.AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!stopped.Succeeded);
            Require(stopped.Reason == OperatorReason.EvidenceGateFailed);
            Require(stopped.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(port.CallCount == 0);
            RecoverySnapshot pending = scope.Facade.Verify();
            Require(pending.PendingRollbackAttempts.SequenceEqual(
                ["remove-root-device"],
                StringComparer.Ordinal));
            Require(scope.RecordCount == recordCountBefore + 1);
            Require(ProductionProofWorkflowDispatch.Select(pending).Action ==
                ProductionProofWorkflowAction.ReconcilePendingRootDeviceRollback);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeRootDeviceRollbackPort port = new(RootDeviceReconciledObservation());
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            AdvanceToRootDeviceRollback(scope, driver);
            RecoverySnapshot beforeRollback = scope.Facade.Verify();
            int recordCountBefore = scope.RecordCount;
            scope.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate;

            WorkflowStepResult stopped = driver.AdvanceAsync(
                scope.Facade,
                beforeRollback,
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!stopped.Succeeded);
            Require(stopped.Reason == OperatorReason.StateUnavailable);
            Require(stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(port.CallCount == 0);
            Require(scope.RecordCount == recordCountBefore);
            Require(ProductionProofWorkflowDispatch.Select(scope.Facade.Verify()).Action ==
                ProductionProofWorkflowAction.RollbackRootDevice);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeRootDeviceRollbackPort port = new(
                RootDeviceReconciledObservation(),
                () => scope.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate);
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            AdvanceToRootDeviceRollback(scope, driver);
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult interrupted = driver.AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!interrupted.Succeeded);
            Require(interrupted.Reason == OperatorReason.StateUnavailable);
            Require(interrupted.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(port.CallCount == 1);
            RecoverySnapshot pending = scope.Facade.Verify();
            Require(pending.PendingRollbackAttempts.SequenceEqual(
                ["remove-root-device"],
                StringComparer.Ordinal));
            Require(scope.RecordCount == recordCountBefore + 1);

            FakeRootDeviceRollbackPort freshPort = new(RootDeviceReconciledObservation());
            ProductionProofWorkflowDriver freshDriver = new(
                new ProductionReceiptStoreStepExecutor(freshPort));
            WorkflowStepResult reconciled = freshDriver.AdvanceAsync(
                scope.Facade,
                pending,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!reconciled.Succeeded);
            Require(reconciled.Reason == OperatorReason.EvidenceGateFailed);
            Require(reconciled.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(freshPort.CallCount == 0);
            RecoverySnapshot after = scope.Facade.Verify();
            Require(after.PendingRollbackAttempts.Count == 0);
            Require(after.ActiveMutationIds.Contains(
                "create-root-device",
                StringComparer.Ordinal));
            Require(scope.RecordCount == recordCountBefore + 2);
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.RollbackDriverPackage);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeRootDeviceRollbackPort port = new(
                RootDeviceReconciledObservation(),
                () => scope.Store.CrashPoint = AtomicWriteCrashPoint.AfterAtomicRename);
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            AdvanceToRootDeviceRollback(scope, driver);
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(result.Succeeded);
            Require(result.Reason == OperatorReason.Ok);
            Require(result.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(port.CallCount == 1);
            RecoverySnapshot after = scope.Facade.Verify();
            Require(!after.ActiveMutationIds.Contains(
                "create-root-device",
                StringComparer.Ordinal));
            Require(after.PendingRollbackAttempts.Count == 0);
            Require(scope.RecordCount == recordCountBefore + 2);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            RootDeviceRollbackObservation unresolvedCommit = new(
                RootDeviceRollbackInvocation.Failed,
                Win32ErrorCode: 5,
                RebootRequired: false,
                RootDeviceReadbackState.Exact,
                ReadbackSha256: new string('e', 64));
            FakeRootDeviceRollbackPort port = new(
                unresolvedCommit,
                () => scope.Store.CrashPoint = AtomicWriteCrashPoint.AfterAtomicRename);
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            AdvanceToRootDeviceRollback(scope, driver);
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!result.Succeeded);
            Require(result.Reason == OperatorReason.EvidenceGateFailed);
            Require(result.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(port.CallCount == 1);
            RecoverySnapshot after = scope.Facade.Verify();
            Require(after.ActiveMutationIds.Contains(
                "create-root-device",
                StringComparer.Ordinal));
            Require(after.PendingRollbackAttempts.Count == 0);
            Require(scope.RecordCount == recordCountBefore + 2);
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.RollbackDriverPackage);
        }

        RootDeviceRollbackObservation[] unresolved =
        [
            new(
                RootDeviceRollbackInvocation.Succeeded,
                Win32ErrorCode: 0,
                RebootRequired: true,
                RootDeviceReadbackState.Absent,
                ReadbackSha256: new string('b', 64)),
            new(
                RootDeviceRollbackInvocation.Failed,
                Win32ErrorCode: 5,
                RebootRequired: false,
                RootDeviceReadbackState.Exact,
                ReadbackSha256: new string('c', 64)),
            new(
                RootDeviceRollbackInvocation.OutcomeUnknown,
                Win32ErrorCode: null,
                RebootRequired: false,
                RootDeviceReadbackState.Unknown,
                ReadbackSha256: new string('d', 64)),
        ];
        foreach (RootDeviceRollbackObservation observation in unresolved)
        {
            using Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
                Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                    Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial);
            FakeRootDeviceRollbackPort port = new(observation);
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(port));
            AdvanceToRootDeviceRollback(scope, driver);
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                scope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!result.Succeeded);
            Require(result.Reason == OperatorReason.EvidenceGateFailed);
            Require(result.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(port.CallCount == 1);
            RecoverySnapshot after = scope.Facade.Verify();
            RecoveryMutationSnapshot root = after.Mutations.Single(mutation =>
                mutation.ForwardId == "create-root-device");
            Require(root.Active);
            Require(root.RollbackAttempted);
            Require(!root.RollbackAttemptPending);
            Require(after.PendingRollbackAttempts.Count == 0);
            Require(scope.RecordCount == recordCountBefore + 2);
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.RollbackDriverPackage);
        }
    }

    private static void WindowsRootDeviceRollbackPortPureTests()
    {
        using Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
            Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial);
        ExactRollbackSelector selector = scope.Facade.ReadExactRollbackSelector(
            "create-root-device");

        FakeRootDeviceNativeApi native = new(
            [
                new RootDeviceNativeReadback(RootDeviceReadbackState.Exact, null),
                new RootDeviceNativeReadback(RootDeviceReadbackState.Absent, null),
            ],
            new RootDeviceNativeRemoval(
                RootDeviceRollbackInvocation.Succeeded,
                Win32ErrorCode: 0,
                RebootRequired: false));
        WindowsRootDeviceRollbackPort port = new(native);
        RootDeviceRollbackObservation result = port.RemoveOnceAndReadBack(selector);
        Require(result.Invocation == RootDeviceRollbackInvocation.Succeeded);
        Require(result.ReadbackState == RootDeviceReadbackState.Absent);
        Require(!result.RebootRequired);
        Require(result.Win32ErrorCode == 0);
        Require(ContractPatterns.IsSha256(result.ReadbackSha256));
        Require(result.ToString() == nameof(RootDeviceRollbackObservation));
        Require(native.ReadCount == 2);
        Require(native.RemoveCount == 1);
        Require(native.SelectorMatched);

        FakeRootDeviceNativeApi absentNative = new(
            [new RootDeviceNativeReadback(RootDeviceReadbackState.Absent, 433)],
            new RootDeviceNativeRemoval(
                RootDeviceRollbackInvocation.OutcomeUnknown,
                Win32ErrorCode: null,
                RebootRequired: false));
        result = new WindowsRootDeviceRollbackPort(absentNative)
            .RemoveOnceAndReadBack(selector);
        Require(result.Invocation == RootDeviceRollbackInvocation.NotNeeded);
        Require(result.ReadbackState == RootDeviceReadbackState.Absent);
        Require(result.Win32ErrorCode is null);
        Require(absentNative.ReadCount == 1);
        Require(absentNative.RemoveCount == 0);

        FakeRootDeviceNativeApi mismatchNative = new(
            [new RootDeviceNativeReadback(RootDeviceReadbackState.SelectorMismatch, null)],
            new RootDeviceNativeRemoval(
                RootDeviceRollbackInvocation.OutcomeUnknown,
                Win32ErrorCode: null,
                RebootRequired: false));
        result = new WindowsRootDeviceRollbackPort(mismatchNative)
            .RemoveOnceAndReadBack(selector);
        Require(result.Invocation == RootDeviceRollbackInvocation.OutcomeUnknown);
        Require(result.ReadbackState == RootDeviceReadbackState.SelectorMismatch);
        Require(mismatchNative.ReadCount == 1);
        Require(mismatchNative.RemoveCount == 0);
    }

    private static void ProductionDriverPackageRollbackDriverIntegrationTests()
    {
        using Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
            Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial);
        FakeRootDeviceRollbackPort rootPort = new(RootDeviceReconciledObservation());
        FakeDriverPackageRollbackPort packagePort = new(
            DriverPackageReconciledObservation());
        ProductionProofWorkflowDriver driver = new(
            new ProductionReceiptStoreStepExecutor(rootPort, packagePort));
        AdvanceToDriverPackageRollback(scope, driver);
        RecoverySnapshot beforePackage = scope.Facade.Verify();
        int recordCountBefore = scope.RecordCount;

        WorkflowStepResult packageResult = driver.AdvanceAsync(
            scope.Facade,
            beforePackage,
            CancellationToken.None).GetAwaiter().GetResult();

        Require(packageResult.Succeeded);
        Require(packageResult.Reason == OperatorReason.Ok);
        Require(packageResult.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(packagePort.CallCount == 1);
        RecoverySnapshot after = scope.Facade.Verify();
        Require(!after.ActiveMutationIds.Contains(
            "install-driver-package",
            StringComparer.Ordinal));
        Require(after.PendingRollbackAttempts.Count == 0);
        Require(scope.RecordCount == recordCountBefore + 2);
        Require(ProductionProofWorkflowDispatch.Select(after).Action ==
            ProductionProofWorkflowAction.RollbackCertificate);

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope attemptScope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeDriverPackageRollbackPort attemptPort = new(
                DriverPackageReconciledObservation());
            ProductionProofWorkflowDriver attemptDriver = new(
                new ProductionReceiptStoreStepExecutor(
                    new FakeRootDeviceRollbackPort(RootDeviceReconciledObservation()),
                    attemptPort));
            AdvanceToDriverPackageRollback(attemptScope, attemptDriver);
            int attemptRecordCount = attemptScope.RecordCount;
            attemptScope.Store.CrashPoint = AtomicWriteCrashPoint.AfterAtomicRename;

            WorkflowStepResult stopped = attemptDriver.AdvanceAsync(
                attemptScope.Facade,
                attemptScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!stopped.Succeeded);
            Require(stopped.Reason == OperatorReason.EvidenceGateFailed);
            Require(stopped.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(attemptPort.CallCount == 0);
            RecoverySnapshot pending = attemptScope.Facade.Verify();
            Require(pending.PendingRollbackAttempts.SequenceEqual(
                ["delete-driver-package"],
                StringComparer.Ordinal));
            Require(attemptScope.RecordCount == attemptRecordCount + 1);
            Require(ProductionProofWorkflowDispatch.Select(pending).Action ==
                ProductionProofWorkflowAction.ReconcilePendingDriverPackageRollback);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope preWriteScope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeDriverPackageRollbackPort preWritePort = new(
                DriverPackageReconciledObservation());
            ProductionProofWorkflowDriver preWriteDriver = new(
                new ProductionReceiptStoreStepExecutor(
                    new FakeRootDeviceRollbackPort(RootDeviceReconciledObservation()),
                    preWritePort));
            AdvanceToDriverPackageRollback(preWriteScope, preWriteDriver);
            int preWriteRecordCount = preWriteScope.RecordCount;
            preWriteScope.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate;

            WorkflowStepResult stopped = preWriteDriver.AdvanceAsync(
                preWriteScope.Facade,
                preWriteScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!stopped.Succeeded);
            Require(stopped.Reason == OperatorReason.StateUnavailable);
            Require(stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(preWritePort.CallCount == 0);
            Require(preWriteScope.RecordCount == preWriteRecordCount);
            Require(ProductionProofWorkflowDispatch.Select(preWriteScope.Facade.Verify()).Action ==
                ProductionProofWorkflowAction.RollbackDriverPackage);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope resultScope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeDriverPackageRollbackPort resultPort = new(
                DriverPackageReconciledObservation(),
                () => resultScope.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate);
            ProductionProofWorkflowDriver resultDriver = new(
                new ProductionReceiptStoreStepExecutor(
                    new FakeRootDeviceRollbackPort(RootDeviceReconciledObservation()),
                    resultPort));
            AdvanceToDriverPackageRollback(resultScope, resultDriver);
            int resultRecordCount = resultScope.RecordCount;

            WorkflowStepResult interrupted = resultDriver.AdvanceAsync(
                resultScope.Facade,
                resultScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!interrupted.Succeeded);
            Require(interrupted.Reason == OperatorReason.StateUnavailable);
            Require(interrupted.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(resultPort.CallCount == 1);
            RecoverySnapshot pending = resultScope.Facade.Verify();
            Require(pending.PendingRollbackAttempts.SequenceEqual(
                ["delete-driver-package"],
                StringComparer.Ordinal));
            Require(resultScope.RecordCount == resultRecordCount + 1);

            FakeDriverPackageRollbackPort freshPort = new(
                DriverPackageReconciledObservation());
            ProductionProofWorkflowDriver freshDriver = new(
                new ProductionReceiptStoreStepExecutor(
                    new FakeRootDeviceRollbackPort(RootDeviceReconciledObservation()),
                    freshPort));
            WorkflowStepResult reconciled = freshDriver.AdvanceAsync(
                resultScope.Facade,
                pending,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!reconciled.Succeeded);
            Require(reconciled.Reason == OperatorReason.EvidenceGateFailed);
            Require(reconciled.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(freshPort.CallCount == 0);
            RecoverySnapshot reconciledState = resultScope.Facade.Verify();
            Require(reconciledState.PendingRollbackAttempts.Count == 0);
            Require(reconciledState.ActiveMutationIds.Contains(
                "install-driver-package",
                StringComparer.Ordinal));
            Require(resultScope.RecordCount == resultRecordCount + 2);
            Require(ProductionProofWorkflowDispatch.Select(reconciledState).Action ==
                ProductionProofWorkflowAction.RollbackCertificate);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope commitScope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeDriverPackageRollbackPort commitPort = new(
                DriverPackageReconciledObservation(),
                () => commitScope.Store.CrashPoint = AtomicWriteCrashPoint.AfterAtomicRename);
            ProductionProofWorkflowDriver commitDriver = new(
                new ProductionReceiptStoreStepExecutor(
                    new FakeRootDeviceRollbackPort(RootDeviceReconciledObservation()),
                    commitPort));
            AdvanceToDriverPackageRollback(commitScope, commitDriver);
            int commitRecordCount = commitScope.RecordCount;

            WorkflowStepResult committed = commitDriver.AdvanceAsync(
                commitScope.Facade,
                commitScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(committed.Succeeded);
            Require(commitPort.CallCount == 1);
            RecoverySnapshot committedState = commitScope.Facade.Verify();
            Require(!committedState.ActiveMutationIds.Contains(
                "install-driver-package",
                StringComparer.Ordinal));
            Require(committedState.PendingRollbackAttempts.Count == 0);
            Require(commitScope.RecordCount == commitRecordCount + 2);
        }

        DriverPackageRollbackObservation[] unresolved =
        [
            new(
                DriverPackageRollbackInvocation.Succeeded,
                ActionExitCode: 3010,
                RebootRequired: true,
                DriverPackageReadbackState.Absent,
                ReadbackSha256: new string('b', 64)),
            new(
                DriverPackageRollbackInvocation.Failed,
                ActionExitCode: 5,
                RebootRequired: false,
                DriverPackageReadbackState.Residue,
                ReadbackSha256: new string('c', 64)),
            new(
                DriverPackageRollbackInvocation.OutcomeUnknown,
                ActionExitCode: null,
                RebootRequired: false,
                DriverPackageReadbackState.Unknown,
                ReadbackSha256: new string('d', 64)),
        ];
        for (int unresolvedIndex = 0; unresolvedIndex < unresolved.Length; unresolvedIndex++)
        {
            DriverPackageRollbackObservation observation = unresolved[unresolvedIndex];
            using Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope unresolvedScope =
                Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                    Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial);
            FakeDriverPackageRollbackPort unresolvedPort = new(
                observation,
                unresolvedIndex == 0
                    ? () => unresolvedScope.Store.CrashPoint =
                        AtomicWriteCrashPoint.AfterAtomicRename
                    : null);
            ProductionProofWorkflowDriver unresolvedDriver = new(
                new ProductionReceiptStoreStepExecutor(
                    new FakeRootDeviceRollbackPort(RootDeviceReconciledObservation()),
                    unresolvedPort));
            AdvanceToDriverPackageRollback(unresolvedScope, unresolvedDriver);
            int unresolvedRecordCount = unresolvedScope.RecordCount;

            WorkflowStepResult unresolvedResult = unresolvedDriver.AdvanceAsync(
                unresolvedScope.Facade,
                unresolvedScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!unresolvedResult.Succeeded);
            Require(unresolvedResult.Reason == OperatorReason.EvidenceGateFailed);
            Require(unresolvedResult.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(unresolvedPort.CallCount == 1);
            RecoverySnapshot unresolvedState = unresolvedScope.Facade.Verify();
            RecoveryMutationSnapshot package = unresolvedState.Mutations.Single(mutation =>
                mutation.ForwardId == "install-driver-package");
            Require(package.Active);
            Require(package.RollbackAttempted);
            Require(!package.RollbackAttemptPending);
            Require(unresolvedState.PendingRollbackAttempts.Count == 0);
            Require(unresolvedScope.RecordCount == unresolvedRecordCount + 2);
            Require(ProductionProofWorkflowDispatch.Select(unresolvedState).Action ==
                ProductionProofWorkflowAction.RollbackCertificate);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope malformedScope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeDriverPackageRollbackPort malformedPort = new(
                DriverPackageReconciledObservation() with { ReadbackSha256 = "not-a-hash" });
            ProductionProofWorkflowDriver malformedDriver = new(
                new ProductionReceiptStoreStepExecutor(
                    new FakeRootDeviceRollbackPort(RootDeviceReconciledObservation()),
                    malformedPort));
            AdvanceToDriverPackageRollback(malformedScope, malformedDriver);
            int malformedRecordCount = malformedScope.RecordCount;

            WorkflowStepResult malformed = malformedDriver.AdvanceAsync(
                malformedScope.Facade,
                malformedScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!malformed.Succeeded);
            Require(malformed.Reason == OperatorReason.StateUnavailable);
            Require(malformed.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(malformedPort.CallCount == 1);
            Require(malformedScope.RecordCount == malformedRecordCount + 1);
            Require(malformedScope.Facade.Verify().PendingRollbackAttempts.SequenceEqual(
                ["delete-driver-package"],
                StringComparer.Ordinal));
        }
    }

    private static void AdvanceToDriverPackageRollback(
        Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope,
        ProductionProofWorkflowDriver driver)
    {
        AdvanceToRootDeviceRollback(scope, driver);
        WorkflowStepResult rootResult = driver.AdvanceAsync(
            scope.Facade,
            scope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(rootResult.Succeeded);
        Require(ProductionProofWorkflowDispatch.Select(scope.Facade.Verify()).Action ==
            ProductionProofWorkflowAction.RollbackDriverPackage);
    }

    private static void ProductionCertificateRollbackDriverIntegrationTests()
    {
        using Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
            Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial);
        FakeDriverPackageRollbackPort packagePort = new(
            DriverPackageReconciledObservation());
        FakeCertificateRollbackPort certificatePort = new(
            CertificateReconciledObservation());
        ProductionProofWorkflowDriver driver = new(
            new ProductionReceiptStoreStepExecutor(
                new FakeRootDeviceRollbackPort(RootDeviceReconciledObservation()),
                packagePort,
                certificatePort));
        AdvanceToCertificateRollback(scope, driver);

        int recordCountBefore = scope.RecordCount;
        WorkflowStepResult certificateResult = driver.AdvanceAsync(
            scope.Facade,
            scope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult();

        Require(certificateResult.Succeeded);
        Require(certificateResult.Reason == OperatorReason.Ok);
        Require(certificateResult.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(certificatePort.CallCount == 1);
        Require(scope.RecordCount == recordCountBefore + 2);
        RecoverySnapshot after = scope.Facade.Verify();
        Require(!after.ActiveMutationIds.Contains(
            "create-test-certificate",
            StringComparer.Ordinal));
        Require(after.PendingRollbackAttempts.Count == 0);
        Require(ProductionProofWorkflowDispatch.Select(after).Action ==
            ProductionProofWorkflowAction.RollbackSignedAssets);

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope attemptScope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeCertificateRollbackPort attemptPort = new(
                CertificateReconciledObservation());
            ProductionProofWorkflowDriver attemptDriver = CertificateRollbackDriver(
                attemptPort);
            AdvanceToCertificateRollback(attemptScope, attemptDriver);
            int attemptRecordCount = attemptScope.RecordCount;
            attemptScope.Store.CrashPoint = AtomicWriteCrashPoint.AfterAtomicRename;

            WorkflowStepResult stopped = attemptDriver.AdvanceAsync(
                attemptScope.Facade,
                attemptScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!stopped.Succeeded);
            Require(stopped.Reason == OperatorReason.EvidenceGateFailed);
            Require(stopped.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(attemptPort.CallCount == 0);
            RecoverySnapshot pending = attemptScope.Facade.Verify();
            Require(pending.PendingRollbackAttempts.SequenceEqual(
                ["remove-test-certificate"],
                StringComparer.Ordinal));
            Require(attemptScope.RecordCount == attemptRecordCount + 1);
            Require(ProductionProofWorkflowDispatch.Select(pending).Action ==
                ProductionProofWorkflowAction.ReconcilePendingCertificateRollback);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope resultScope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeCertificateRollbackPort resultPort = new(
                CertificateReconciledObservation(),
                () => resultScope.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate);
            ProductionProofWorkflowDriver resultDriver = CertificateRollbackDriver(resultPort);
            AdvanceToCertificateRollback(resultScope, resultDriver);
            int resultRecordCount = resultScope.RecordCount;

            WorkflowStepResult interrupted = resultDriver.AdvanceAsync(
                resultScope.Facade,
                resultScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!interrupted.Succeeded);
            Require(interrupted.Reason == OperatorReason.StateUnavailable);
            Require(interrupted.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(resultPort.CallCount == 1);
            RecoverySnapshot pending = resultScope.Facade.Verify();
            Require(pending.PendingRollbackAttempts.SequenceEqual(
                ["remove-test-certificate"],
                StringComparer.Ordinal));
            Require(resultScope.RecordCount == resultRecordCount + 1);

            FakeCertificateRollbackPort freshPort = new(
                CertificateReconciledObservation());
            ProductionProofWorkflowDriver freshDriver = CertificateRollbackDriver(freshPort);
            WorkflowStepResult reconciled = freshDriver.AdvanceAsync(
                resultScope.Facade,
                pending,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!reconciled.Succeeded);
            Require(reconciled.Reason == OperatorReason.EvidenceGateFailed);
            Require(reconciled.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(freshPort.CallCount == 0);
            RecoverySnapshot reconciledState = resultScope.Facade.Verify();
            Require(reconciledState.PendingRollbackAttempts.Count == 0);
            Require(reconciledState.ActiveMutationIds.Contains(
                "create-test-certificate",
                StringComparer.Ordinal));
            Require(resultScope.RecordCount == resultRecordCount + 2);
            Require(ProductionProofWorkflowDispatch.Select(reconciledState).Action ==
                ProductionProofWorkflowAction.RollbackSignedAssets);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope preWriteScope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeCertificateRollbackPort preWritePort = new(
                CertificateReconciledObservation());
            ProductionProofWorkflowDriver preWriteDriver = CertificateRollbackDriver(
                preWritePort);
            AdvanceToCertificateRollback(preWriteScope, preWriteDriver);
            int preWriteRecordCount = preWriteScope.RecordCount;
            preWriteScope.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate;

            WorkflowStepResult stopped = preWriteDriver.AdvanceAsync(
                preWriteScope.Facade,
                preWriteScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!stopped.Succeeded);
            Require(stopped.Reason == OperatorReason.StateUnavailable);
            Require(stopped.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(preWritePort.CallCount == 0);
            Require(preWriteScope.RecordCount == preWriteRecordCount);
            Require(ProductionProofWorkflowDispatch.Select(
                preWriteScope.Facade.Verify()).Action ==
                ProductionProofWorkflowAction.RollbackCertificate);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope commitScope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeCertificateRollbackPort commitPort = new(
                CertificateReconciledObservation(),
                () => commitScope.Store.CrashPoint = AtomicWriteCrashPoint.AfterAtomicRename);
            ProductionProofWorkflowDriver commitDriver = CertificateRollbackDriver(commitPort);
            AdvanceToCertificateRollback(commitScope, commitDriver);
            int commitRecordCount = commitScope.RecordCount;

            WorkflowStepResult committed = commitDriver.AdvanceAsync(
                commitScope.Facade,
                commitScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(committed.Succeeded);
            Require(commitPort.CallCount == 1);
            RecoverySnapshot committedState = commitScope.Facade.Verify();
            Require(!committedState.ActiveMutationIds.Contains(
                "create-test-certificate",
                StringComparer.Ordinal));
            Require(committedState.PendingRollbackAttempts.Count == 0);
            Require(commitScope.RecordCount == commitRecordCount + 2);
        }

        CertificateRollbackObservation[] unresolved =
        [
            new(
                CertificateRollbackInvocation.Failed,
                ActionExitCode: null,
                CertificateReadbackState.Residue,
                ReadbackSha256: new string('c', 64)),
            new(
                CertificateRollbackInvocation.OutcomeUnknown,
                ActionExitCode: null,
                CertificateReadbackState.Unknown,
                ReadbackSha256: new string('d', 64)),
        ];
        for (int unresolvedIndex = 0;
             unresolvedIndex < unresolved.Length;
             unresolvedIndex++)
        {
            CertificateRollbackObservation observation = unresolved[unresolvedIndex];
            using Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope unresolvedScope =
                Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                    Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial);
            FakeCertificateRollbackPort unresolvedPort = new(
                observation,
                unresolvedIndex == 0
                    ? () => unresolvedScope.Store.CrashPoint =
                        AtomicWriteCrashPoint.AfterAtomicRename
                    : null);
            ProductionProofWorkflowDriver unresolvedDriver = CertificateRollbackDriver(
                unresolvedPort);
            AdvanceToCertificateRollback(unresolvedScope, unresolvedDriver);
            int unresolvedRecordCount = unresolvedScope.RecordCount;

            WorkflowStepResult unresolvedResult = unresolvedDriver.AdvanceAsync(
                unresolvedScope.Facade,
                unresolvedScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!unresolvedResult.Succeeded);
            Require(unresolvedResult.Reason == OperatorReason.EvidenceGateFailed);
            Require(unresolvedResult.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(unresolvedPort.CallCount == 1);
            RecoverySnapshot unresolvedState = unresolvedScope.Facade.Verify();
            RecoveryMutationSnapshot certificate = unresolvedState.Mutations.Single(mutation =>
                mutation.ForwardId == "create-test-certificate");
            Require(certificate.Active);
            Require(certificate.RollbackAttempted);
            Require(!certificate.RollbackAttemptPending);
            Require(unresolvedState.PendingRollbackAttempts.Count == 0);
            Require(unresolvedScope.RecordCount == unresolvedRecordCount + 2);
            Require(ProductionProofWorkflowDispatch.Select(unresolvedState).Action ==
                ProductionProofWorkflowAction.RollbackSignedAssets);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope malformedScope =
               Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                   Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            FakeCertificateRollbackPort malformedPort = new(
                CertificateReconciledObservation() with
                {
                    ReadbackSha256 = "not-a-hash",
                });
            ProductionProofWorkflowDriver malformedDriver = CertificateRollbackDriver(
                malformedPort);
            AdvanceToCertificateRollback(malformedScope, malformedDriver);
            int malformedRecordCount = malformedScope.RecordCount;

            WorkflowStepResult malformed = malformedDriver.AdvanceAsync(
                malformedScope.Facade,
                malformedScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!malformed.Succeeded);
            Require(malformed.Reason == OperatorReason.StateUnavailable);
            Require(malformed.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(malformedPort.CallCount == 1);
            Require(malformedScope.RecordCount == malformedRecordCount + 1);
            Require(malformedScope.Facade.Verify().PendingRollbackAttempts.SequenceEqual(
                ["remove-test-certificate"],
                StringComparer.Ordinal));
        }
    }

    private static ProductionProofWorkflowDriver CertificateRollbackDriver(
        ICertificateRollbackPort certificatePort) => new(
            new ProductionReceiptStoreStepExecutor(
                new FakeRootDeviceRollbackPort(RootDeviceReconciledObservation()),
                new FakeDriverPackageRollbackPort(DriverPackageReconciledObservation()),
                certificatePort));

    private static void AdvanceToCertificateRollback(
        Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope,
        ProductionProofWorkflowDriver driver)
    {
        AdvanceToDriverPackageRollback(scope, driver);
        WorkflowStepResult packageResult = driver.AdvanceAsync(
            scope.Facade,
            scope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(packageResult.Succeeded);
        Require(ProductionProofWorkflowDispatch.Select(scope.Facade.Verify()).Action ==
            ProductionProofWorkflowAction.RollbackCertificate);
    }

    private static void WindowsDriverPackageRollbackPortPureTests()
    {
        using Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
            Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial);
        ExactRollbackSelector selector = scope.Facade.ReadExactRollbackSelector(
            "install-driver-package");
        string expectedPinSetSha256 = scope.Facade.Verify().ApprovedPinSetSha256;
        byte[] readiness = JsonBytes(new Dictionary<string, object?>
        {
            ["code"] = "WVAC_READINESS_V1",
            ["mutatesSystem"] = false,
            ["targetDeviceCount"] = 0,
            ["targetDriverPackageCount"] = 0,
            ["targetServiceCount"] = 0,
            ["targetServiceKeyPresent"] = false,
            ["targetDriverStoreFolderCount"] = 0,
            ["targetLegacyDriverBinaryPresent"] = false,
        });
        readiness = [.. readiness, (byte)'\n'];

        FakeDriverPackageRollbackProcessSession session = new(
        [
            CompletedProcess(new FakeProcessDefinition(0, [])),
            CompletedProcess(new FakeProcessDefinition(0, readiness)),
        ]);
        FakeDriverPackageRollbackProcessSessionFactory factory = new(session);
        FakeInstalledDriverPackageReader reader = new(
        [
            DriverPackageReadbackState.Exact,
            DriverPackageReadbackState.Absent,
        ]);
        WindowsDriverPackageRollbackPort port = new(factory, reader);
        DriverPackageRollbackObservation result = port.DeleteOnceAndReadBackAsync(
            selector,
            expectedPinSetSha256,
            CancellationToken.None).GetAwaiter().GetResult();

        Require(result.Invocation == DriverPackageRollbackInvocation.Succeeded);
        Require(result.ActionExitCode == 0);
        Require(!result.RebootRequired);
        Require(result.ReadbackState == DriverPackageReadbackState.Absent);
        Require(ContractPatterns.IsSha256(result.ReadbackSha256));
        Require(result.ToString() == nameof(DriverPackageRollbackObservation));
        Require(factory.OpenCount == 1);
        Require(factory.ExpectedPinSetSha256 == expectedPinSetSha256);
        Require(reader.CallCount == 2);
        Require(session.Requests.Count == 2);
        FixedProcessRequest deletion = session.Requests[0];
        Require(deletion.Operation == FixedProcessOperation.DeleteDriverPackage);
        Require(deletion.Executable == FixedExecutable.PnpUtil);
        Require(deletion.Arguments.SequenceEqual(
            ["/delete-driver", "oem42.inf"],
            StringComparer.Ordinal));
        Require(deletion.Arguments.All(argument => argument is not (
            "/uninstall" or "/force" or "/reboot")));
        Require(session.Requests[1].Operation == FixedProcessOperation.CollectReadiness);

        FakeDriverPackageRollbackProcessSession absentSession = new(
        [
            CompletedProcess(new FakeProcessDefinition(0, readiness)),
        ]);
        DriverPackageRollbackObservation absent = new WindowsDriverPackageRollbackPort(
            new FakeDriverPackageRollbackProcessSessionFactory(absentSession),
            new FakeInstalledDriverPackageReader([DriverPackageReadbackState.Absent]))
            .DeleteOnceAndReadBackAsync(
                selector,
                expectedPinSetSha256,
                CancellationToken.None).GetAwaiter().GetResult();
        Require(absent.Invocation == DriverPackageRollbackInvocation.NotNeeded);
        Require(absent.ActionExitCode is null);
        Require(absent.ReadbackState == DriverPackageReadbackState.Absent);
        Require(absentSession.Requests.Count == 1);
        Require(absentSession.Requests[0].Operation ==
            FixedProcessOperation.CollectReadiness);

        FakeDriverPackageRollbackProcessSession mismatchSession = new([]);
        DriverPackageRollbackObservation mismatch = new WindowsDriverPackageRollbackPort(
            new FakeDriverPackageRollbackProcessSessionFactory(mismatchSession),
            new FakeInstalledDriverPackageReader(
                [DriverPackageReadbackState.SelectorMismatch]))
            .DeleteOnceAndReadBackAsync(
                selector,
                expectedPinSetSha256,
                CancellationToken.None).GetAwaiter().GetResult();
        Require(mismatch.Invocation == DriverPackageRollbackInvocation.OutcomeUnknown);
        Require(mismatch.ReadbackState == DriverPackageReadbackState.SelectorMismatch);
        Require(mismatchSession.Requests.Count == 0);

        FakeDriverPackageRollbackProcessSession rebootSession = new(
        [
            CompletedProcess(new FakeProcessDefinition(3010, [])),
            CompletedProcess(new FakeProcessDefinition(0, readiness)),
        ]);
        DriverPackageRollbackObservation reboot = new WindowsDriverPackageRollbackPort(
            new FakeDriverPackageRollbackProcessSessionFactory(rebootSession),
            new FakeInstalledDriverPackageReader(
            [
                DriverPackageReadbackState.Exact,
                DriverPackageReadbackState.Absent,
            ]))
            .DeleteOnceAndReadBackAsync(
                selector,
                expectedPinSetSha256,
                CancellationToken.None).GetAwaiter().GetResult();
        Require(reboot.Invocation == DriverPackageRollbackInvocation.Succeeded);
        Require(reboot.ActionExitCode == 3010);
        Require(reboot.RebootRequired);
        Require(reboot.ReadbackState == DriverPackageReadbackState.Absent);

        FakeDriverPackageRollbackProcessSession uncertainStoppedSession = new(
        [
            CompletedProcess(
                new FakeProcessDefinition(0, []),
                exitDrainUncertain: true),
            CompletedProcess(new FakeProcessDefinition(0, readiness)),
        ]);
        FakeInstalledDriverPackageReader uncertainStoppedReader = new(
        [
            DriverPackageReadbackState.Exact,
            DriverPackageReadbackState.Absent,
        ]);
        DriverPackageRollbackObservation uncertainStopped =
            new WindowsDriverPackageRollbackPort(
                new FakeDriverPackageRollbackProcessSessionFactory(
                    uncertainStoppedSession),
                uncertainStoppedReader)
            .DeleteOnceAndReadBackAsync(
                selector,
                expectedPinSetSha256,
                CancellationToken.None).GetAwaiter().GetResult();
        Require(uncertainStopped.Invocation ==
            DriverPackageRollbackInvocation.OutcomeUnknown);
        Require(uncertainStopped.ActionExitCode is null);
        Require(!uncertainStopped.RebootRequired);
        Require(uncertainStopped.ReadbackState == DriverPackageReadbackState.Absent);
        Require(uncertainStoppedReader.CallCount == 2);
        Require(uncertainStoppedSession.Requests.Count == 2);
        Require(uncertainStoppedSession.Requests[1].Operation ==
            FixedProcessOperation.CollectReadiness);

        FakeDriverPackageRollbackProcessSession uncertainAliveSession = new(
        [
            CompletedProcess(
                new FakeProcessDefinition(0, []),
                processMayBeAlive: true),
        ]);
        FakeInstalledDriverPackageReader uncertainAliveReader = new(
        [
            DriverPackageReadbackState.Exact,
            DriverPackageReadbackState.Absent,
        ]);
        DriverPackageRollbackObservation uncertainAlive =
            new WindowsDriverPackageRollbackPort(
                new FakeDriverPackageRollbackProcessSessionFactory(
                    uncertainAliveSession),
                uncertainAliveReader)
            .DeleteOnceAndReadBackAsync(
                selector,
                expectedPinSetSha256,
                CancellationToken.None).GetAwaiter().GetResult();
        Require(uncertainAlive.Invocation ==
            DriverPackageRollbackInvocation.OutcomeUnknown);
        Require(uncertainAlive.ReadbackState == DriverPackageReadbackState.Unknown);
        Require(uncertainAliveReader.CallCount == 2);
        Require(uncertainAliveSession.Requests.Count == 1);
    }

    private static void WindowsBitLockerSuspensionPortPureTests()
    {
        byte[] inf = Encoding.UTF8.GetBytes("bitlocker-port-test-inf");
        byte[] sys = Encoding.UTF8.GetBytes("bitlocker-port-test-sys");
        byte[] cat = Encoding.UTF8.GetBytes("bitlocker-port-test-cat");
        using TempReceiptScope scope = new();
        PreparePreSecurityReadbackScope(scope, inf, sys, cat);
        WorkflowStepResult baseline = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(
                PreSecurityReadbackPort(scope))).AdvanceAsync(
                    scope.Facade,
                    scope.Facade.Verify(),
                    CancellationToken.None).GetAwaiter().GetResult();
        Require(baseline.Succeeded);

        ExactBitLockerForwardBinding binding = scope.Facade
            .ReadExactBitLockerForwardBinding();
        StoredManifest manifest = scope.Facade.ReadManifest();
        JsonElement pin = manifest.PreflightEvidence.GetProperty("pinSamples")[0];
        byte[] pinBytes = StrictJson.Canonicalize(pin);
        byte[] protectionOn = PrivateBitLockerReadbackBytes(
            binding,
            "pre-security");
        byte[] protectionOff = PrivateBitLockerReadbackBytes(
            binding,
            "bitlocker-suspended");
        try
        {
            FakeSecurityRestorationProcessSession successSession = new(
                pinBytes,
                pinBytes,
            [
                CompletedProcess(new FakeProcessDefinition(0, protectionOn)),
                CompletedProcess(new FakeProcessDefinition(0, protectionOn)),
                CompletedProcess(new FakeProcessDefinition(0, [])),
            ]);
            WindowsBitLockerSuspensionPort successPort = new(
                new FakeSecurityRestorationProcessSessionFactory([successSession]));
            using IPreparedBitLockerSuspension prepared = successPort.PrepareAsync(
                    binding,
                    manifest.ApprovedPinSetSha256,
                    CancellationToken.None).GetAwaiter().GetResult() ??
                throw new InvalidOperationException();
            Require(successSession.Requests.Count == 2);
            Require(successSession.Requests.All(request =>
                request.Operation ==
                    FixedProcessOperation.CollectPrivateSecurityReadback));
            BitLockerSuspensionObservation observation = prepared.ExecuteOnceAsync(
                CancellationToken.None).GetAwaiter().GetResult();
            Require(observation.Invocation ==
                BitLockerSuspensionInvocation.Succeeded);
            Require(observation.ActionExitCode == 0);
            Require(ContractPatterns.IsSha256(observation.ProcessEvidenceSha256));
            Require(successSession.Requests.Count == 3);
            FixedProcessRequest action = successSession.Requests[2];
            Require(action.Operation ==
                FixedProcessOperation.SuspendBitLockerSystemVolume);
            Require(action.Executable == FixedExecutable.WindowsPowerShell);
            Require(action.Stdin.Length == 0);
            Require(action.Arguments.Any(argument => argument.Contains(
                "Suspend-BitLocker -MountPoint 'C:' -RebootCount 0 " +
                "-Confirm:$false -ErrorAction Stop | Out-Null",
                StringComparison.Ordinal)));
            ExpectReason(
                () => _ = prepared.ExecuteOnceAsync(CancellationToken.None)
                    .GetAwaiter().GetResult(),
                OperatorReason.ProcessRejected);

            FakeSecurityRestorationProcessSession offSession = new(
                pinBytes,
                pinBytes,
            [
                CompletedProcess(new FakeProcessDefinition(0, protectionOff)),
                CompletedProcess(new FakeProcessDefinition(0, protectionOff)),
            ]);
            BitLockerSuspensionReadback off = new WindowsBitLockerSuspensionPort(
                new FakeSecurityRestorationProcessSessionFactory([offSession]))
                .ReadBackAsync(
                    binding,
                    manifest.ApprovedPinSetSha256,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(off.State == BitLockerSuspensionReadbackState.ProtectionOff);
            Require(ContractPatterns.IsSha256(off.EvidenceSha256));
            Require(offSession.Requests.Count == 2);

            FakeSecurityRestorationProcessSession onSession = new(
                pinBytes,
                pinBytes,
            [
                CompletedProcess(new FakeProcessDefinition(0, protectionOn)),
                CompletedProcess(new FakeProcessDefinition(0, protectionOn)),
            ]);
            BitLockerSuspensionReadback on = new WindowsBitLockerSuspensionPort(
                new FakeSecurityRestorationProcessSessionFactory([onSession]))
                .ReadBackAsync(
                    binding,
                    manifest.ApprovedPinSetSha256,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(on.State == BitLockerSuspensionReadbackState.ProtectionOn);
            Require(onSession.Requests.Count == 2);

            byte[] drift = PrivateBitLockerReadbackBytes(
                binding with { VolumeIdentitySha256 = new string('d', 64) },
                "pre-security");
            try
            {
                FakeSecurityRestorationProcessSession driftSession = new(
                    pinBytes,
                    pinBytes,
                [
                    CompletedProcess(new FakeProcessDefinition(0, protectionOn)),
                    CompletedProcess(new FakeProcessDefinition(0, drift)),
                ]);
                FakeSecurityRestorationProcessSessionFactory driftFactory = new(
                    [driftSession]);
                IPreparedBitLockerSuspension? rejected =
                    new WindowsBitLockerSuspensionPort(driftFactory).PrepareAsync(
                        binding,
                        manifest.ApprovedPinSetSha256,
                        CancellationToken.None).GetAwaiter().GetResult();
                Require(rejected is null);
                Require(driftSession.Requests.Count == 2);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(drift);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pinBytes);
            CryptographicOperations.ZeroMemory(protectionOn);
            CryptographicOperations.ZeroMemory(protectionOff);
        }
    }

    private static byte[] PrivateBitLockerReadbackBytes(
        ExactBitLockerForwardBinding binding,
        string phase) => JsonBytes(new Dictionary<string, object?>
        {
            ["code"] = "WVAC_PRIVATE_SECURITY_READBACK_V1",
            ["bootIdentityReadSucceeded"] = true,
            ["bootTimeUtc"] = "2026-08-22T00:00:00.0000000Z",
            ["bitLockerVolumeIdentityReadSucceeded"] = true,
            ["bitLockerVolumeIdentitySha256"] = binding.VolumeIdentitySha256,
            ["readiness"] = Wvac.ProtectedReceipts.SelfTests
                .ReadinessForOperatorSelfTest(phase),
            ["mutatesSystem"] = false,
        });

    private static void WindowsTestSigningEnablementPortPureTests()
    {
        byte[] inf = Encoding.UTF8.GetBytes("testsigning-port-test-inf");
        byte[] sys = Encoding.UTF8.GetBytes("testsigning-port-test-sys");
        byte[] cat = Encoding.UTF8.GetBytes("testsigning-port-test-cat");
        using TempReceiptScope scope = new();
        AdvanceToTestSigningStarted(scope, inf, sys, cat);
        ExactTestSigningForwardBinding binding = scope.Facade
            .ReadExactTestSigningForwardBinding();
        StoredManifest manifest = scope.Facade.ReadManifest();
        JsonElement pin = manifest.PreflightEvidence.GetProperty("pinSamples")[0];
        byte[] pinBytes = StrictJson.Canonicalize(pin);
        byte[] secureBootOff = JsonBytes(new Dictionary<string, object?>
        {
            ["code"] = "WVAC_PRIVATE_SECURITY_READBACK_V1",
            ["bootIdentityReadSucceeded"] = true,
            ["bootTimeUtc"] = "2026-08-22T00:01:00Z",
            ["bitLockerVolumeIdentityReadSucceeded"] = true,
            ["bitLockerVolumeIdentitySha256"] = binding.VolumeIdentitySha256,
            ["readiness"] = Wvac.ProtectedReceipts.SelfTests
                .ReadinessForOperatorSelfTest("secure-boot-off"),
            ["mutatesSystem"] = false,
        });
        try
        {
            FakeSecurityRestorationProcessSession session = new(
                pinBytes,
                pinBytes,
            [
                CompletedProcess(new FakeProcessDefinition(0, secureBootOff)),
                CompletedProcess(new FakeProcessDefinition(0, secureBootOff)),
                CompletedProcess(new FakeProcessDefinition(0, [])),
            ]);
            WindowsSecurityRestorationPort port = new(
                new FakeSecurityRestorationProcessSessionFactory([session]));
            using IPreparedTestSigningEnablement prepared = port
                .PrepareTestSigningEnablementAsync(
                    binding,
                    manifest.ApprovedPinSetSha256,
                    CancellationToken.None).GetAwaiter().GetResult() ??
                throw new InvalidOperationException();
            Require(session.Requests.Count == 2);
            Require(session.Requests.All(request => request.Operation ==
                FixedProcessOperation.CollectPrivateSecurityReadback));

            TestSigningEnablementObservation observation = prepared
                .ExecuteOnceAsync(CancellationToken.None)
                .GetAwaiter().GetResult();
            Require(observation.Invocation ==
                TestSigningEnablementInvocation.Succeeded);
            Require(observation.ActionExitCode == 0);
            Require(ContractPatterns.IsSha256(observation.ProcessEvidenceSha256));
            Require(session.Requests.Count == 3);
            FixedProcessRequest action = session.Requests[2];
            Require(action.Operation == FixedProcessOperation.EnableTestSigning);
            Require(action.Executable == FixedExecutable.BcdEdit);
            Require(action.Arguments.SequenceEqual(
                ["/set", "{current}", "testsigning", "on"],
                StringComparer.Ordinal));
            Require(action.Stdin.Length == 0 && action.MaximumStdinBytes == 0);
            ExpectReason(
                () => _ = prepared.ExecuteOnceAsync(CancellationToken.None)
                    .GetAwaiter().GetResult(),
                OperatorReason.ProcessRejected);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pinBytes);
            CryptographicOperations.ZeroMemory(secureBootOff);
        }
    }

    private static void WindowsSecurityRestorationPortPureTests()
    {
        using Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope scope =
            Wvac.ProtectedReceipts.SelfTests
                .CreateSecurityRestorationStoreForOperatorSelfTest();
        ExactTestSigningRollbackBinding binding = scope.Facade
            .ReadExactTestSigningRollbackBinding();
        ExactBitLockerRollbackBinding bitLockerBinding = scope.Facade
            .ReadExactBitLockerRollbackBinding();
        ManifestInput manifest = Wvac.ProtectedReceipts.SelfTests.TestManifestInput();
        JsonElement pin = manifest.PreflightEvidence.GetProperty("pinSamples")[0];
        byte[] pinBytes = StrictJson.Canonicalize(pin);
        JsonElement readiness = manifest.PreflightEvidence
            .GetProperty("readinessSamples")[0];
        byte[] privateReadback = JsonBytes(new Dictionary<string, object?>
        {
            ["code"] = "WVAC_PRIVATE_SECURITY_READBACK_V1",
            ["bootIdentityReadSucceeded"] = true,
            ["bootTimeUtc"] = "2026-08-22T00:00:00.0000000Z",
            ["bitLockerVolumeIdentityReadSucceeded"] = true,
            ["bitLockerVolumeIdentitySha256"] = new string('9', 64),
            ["readiness"] = readiness,
            ["mutatesSystem"] = false,
        });
        byte[] bitLockerSuspendedReadback = JsonBytes(
            new Dictionary<string, object?>
            {
                ["code"] = "WVAC_PRIVATE_SECURITY_READBACK_V1",
                ["bootIdentityReadSucceeded"] = true,
                ["bootTimeUtc"] = "2026-08-22T00:00:00.0000000Z",
                ["bitLockerVolumeIdentityReadSucceeded"] = true,
                ["bitLockerVolumeIdentitySha256"] =
                    PreSecurityVolumeIdentitySha256(),
                ["readiness"] = Wvac.ProtectedReceipts.SelfTests
                    .ReadinessForOperatorSelfTest("bitlocker-suspended"),
                ["mutatesSystem"] = false,
            });
        byte[] secureBootOffReadback = JsonBytes(
            new Dictionary<string, object?>
            {
                ["code"] = "WVAC_PRIVATE_SECURITY_READBACK_V1",
                ["bootIdentityReadSucceeded"] = true,
                ["bootTimeUtc"] = "2026-08-22T00:01:00.0000000Z",
                ["bitLockerVolumeIdentityReadSucceeded"] = true,
                ["bitLockerVolumeIdentitySha256"] =
                    PreSecurityVolumeIdentitySha256(),
                ["readiness"] = Wvac.ProtectedReceipts.SelfTests
                    .ReadinessForOperatorSelfTest("secure-boot-off"),
                ["mutatesSystem"] = false,
            });
        try
        {
            FakeSecurityRestorationProcessSession restoreSession = new(
                pinBytes,
                pinBytes,
            [
                CompletedProcess(new FakeProcessDefinition(0, [])),
            ]);
            FakeSecurityRestorationProcessSession readbackSession = new(
                pinBytes,
                pinBytes,
            [
                CompletedProcess(new FakeProcessDefinition(0, privateReadback)),
                CompletedProcess(new FakeProcessDefinition(0, privateReadback)),
            ]);
            FakeSecurityRestorationProcessSession preSecuritySession = new(
                pinBytes,
                pinBytes,
            [
                CompletedProcess(new FakeProcessDefinition(0, privateReadback)),
                CompletedProcess(new FakeProcessDefinition(0, privateReadback)),
            ]);
            FakeSecurityRestorationProcessSession bitLockerSuspendedSession = new(
                pinBytes,
                pinBytes,
            [
                CompletedProcess(new FakeProcessDefinition(
                    0, bitLockerSuspendedReadback)),
                CompletedProcess(new FakeProcessDefinition(
                    0, bitLockerSuspendedReadback)),
            ]);
            FakeSecurityRestorationProcessSession secureBootOffSession = new(
                pinBytes,
                pinBytes,
            [
                CompletedProcess(new FakeProcessDefinition(
                    0, secureBootOffReadback)),
                CompletedProcess(new FakeProcessDefinition(
                    0, secureBootOffReadback)),
            ]);
            WindowsSecurityRestorationPort port = new(
                new FakeSecurityRestorationProcessSessionFactory(
                    [
                        restoreSession,
                        readbackSession,
                        preSecuritySession,
                        bitLockerSuspendedSession,
                        secureBootOffSession,
                    ]));
            TestSigningRestorationObservation restored =
                port.RestoreTestSigningOnceAsync(
                    binding,
                    manifest.ApprovedPinSetSha256,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(restored.Invocation == TestSigningRestorationInvocation.Succeeded);
            Require(restored.ActionExitCode == 0);
            Require(ContractPatterns.IsSha256(restored.ProcessEvidenceSha256));
            Require(restoreSession.Requests.Count == 1);
            Require(restoreSession.Requests[0].Operation ==
                FixedProcessOperation.RestoreTestSigningAbsent);
            Require(restoreSession.Requests[0].Executable == FixedExecutable.BcdEdit);
            Require(restoreSession.Requests[0].Arguments.SequenceEqual(
                ["/deletevalue", "{current}", "testsigning"],
                StringComparer.Ordinal));

            SecurityRestorationReadback readback = port.CollectReadbackAsync(
                "testsigning-restored",
                manifest.ApprovedPinSetSha256,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(readback.Valid && readback.Payload is not null);
            JsonElement readbackPayload = readback.Payload ??
                throw new InvalidOperationException();
            Require(readbackSession.Requests.Count == 2);
            Require(readbackSession.Requests.All(request =>
                request.Operation == FixedProcessOperation.CollectPrivateSecurityReadback));
            Require(readbackPayload.GetProperty("phase").GetString() ==
                "testsigning-restored");
            Require(readbackPayload.GetProperty("bootIdentitySamples")
                .GetArrayLength() == 2);

            SecurityRestorationReadback preSecurity = port.CollectReadbackAsync(
                "pre-security",
                manifest.ApprovedPinSetSha256,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(preSecurity.Valid && preSecurity.Payload is not null);
            JsonElement preSecurityPayload = preSecurity.Payload ??
                throw new InvalidOperationException();
            Require(preSecurityPayload.GetProperty("phase").GetString() ==
                "pre-security");
            Require(preSecuritySession.Requests.Count == 2);
            Require(preSecuritySession.Requests.All(request =>
                request.Operation == FixedProcessOperation.CollectPrivateSecurityReadback));

            SecurityRestorationReadback bitLockerSuspended =
                port.CollectReadbackAsync(
                    "bitlocker-suspended",
                    manifest.ApprovedPinSetSha256,
                    CancellationToken.None).GetAwaiter().GetResult();
            Require(bitLockerSuspended.Valid &&
                bitLockerSuspended.Payload is not null);
            JsonElement bitLockerSuspendedPayload = bitLockerSuspended.Payload ??
                throw new InvalidOperationException();
            Require(bitLockerSuspendedPayload.GetProperty("phase").GetString() ==
                "bitlocker-suspended");
            Require(bitLockerSuspendedPayload.GetProperty("first")
                .GetProperty("bitLockerProtection").GetString() == "Off");
            Require(bitLockerSuspended.BitLockerVolumeIdentitySha256 ==
                PreSecurityVolumeIdentitySha256());
            Require(bitLockerSuspendedSession.Requests.Count == 2);
            Require(bitLockerSuspendedSession.Requests.All(request =>
                request.Operation ==
                    FixedProcessOperation.CollectPrivateSecurityReadback));

            SecurityRestorationReadback secureBootOff = port.CollectReadbackAsync(
                "secure-boot-off",
                manifest.ApprovedPinSetSha256,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(secureBootOff.Valid && secureBootOff.Payload is not null);
            JsonElement secureBootOffPayload = secureBootOff.Payload ??
                throw new InvalidOperationException();
            Require(secureBootOffPayload.GetProperty("phase").GetString() ==
                "secure-boot-off");
            Require(!secureBootOffPayload.GetProperty("first")
                .GetProperty("secureBoot").GetBoolean());
            Require(secureBootOff.BitLockerVolumeIdentitySha256 ==
                PreSecurityVolumeIdentitySha256());
            Require(secureBootOffSession.Requests.Count == 2);
            Require(secureBootOffSession.Requests.All(request =>
                request.Operation ==
                    FixedProcessOperation.CollectPrivateSecurityReadback));

            JsonElement selector = binding.Selector.CloneJsonElement();
            JsonElement crossCaseSelector = StrictJson.ToElement(
                new Dictionary<string, object?>
                {
                    ["schema"] = selector.GetProperty("schema").GetString(),
                    ["runId"] = selector.GetProperty("runId").GetString(),
                    ["manifestSha256"] = selector.GetProperty("manifestSha256").GetString(),
                    ["forwardId"] = selector.GetProperty("forwardId").GetString(),
                    ["inverseId"] = selector.GetProperty("inverseId").GetString(),
                    ["targetScopeSha256"] = selector
                        .GetProperty("targetScopeSha256").GetString(),
                    ["sourceAndPackageBindingSha256"] = selector
                        .GetProperty("sourceAndPackageBindingSha256").GetString(),
                    ["selectorType"] = selector.GetProperty("selectorType").GetString(),
                    ["selectorData"] = new Dictionary<string, object?>
                    {
                        ["baselineReadbackSha256"] = selector
                            .GetProperty("selectorData")
                            .GetProperty("baselineReadbackSha256").GetString(),
                        ["elementPresent"] = true,
                        ["elementValue"] = false,
                    },
                });
            FakeSecurityRestorationProcessSession rejectedSession = new(
                pinBytes,
                pinBytes,
            [
                CompletedProcess(new FakeProcessDefinition(0, [])),
            ]);
            FakeSecurityRestorationProcessSessionFactory rejectedFactory = new(
                [rejectedSession]);
            TestSigningRestorationObservation rejected =
                new WindowsSecurityRestorationPort(rejectedFactory)
                    .RestoreTestSigningOnceAsync(
                        binding with
                        {
                            Selector = new ExactRollbackSelector(crossCaseSelector),
                        },
                        manifest.ApprovedPinSetSha256,
                        CancellationToken.None).GetAwaiter().GetResult();
            Require(rejected.Invocation ==
                TestSigningRestorationInvocation.OutcomeUnknown);
            Require(rejectedFactory.OpenCount == 0);
            Require(rejectedSession.Requests.Count == 0);

            JsonElement bitLockerOffReadiness = Wvac.ProtectedReceipts.SelfTests
                .ReadinessForOperatorSelfTest("secure-boot-on");
            byte[] bitLockerOffReadback = JsonBytes(new Dictionary<string, object?>
            {
                ["code"] = "WVAC_PRIVATE_SECURITY_READBACK_V1",
                ["bootIdentityReadSucceeded"] = true,
                ["bootTimeUtc"] = "2026-08-22T00:03:00.0000000Z",
                ["bitLockerVolumeIdentityReadSucceeded"] = true,
                ["bitLockerVolumeIdentitySha256"] =
                    bitLockerBinding.VolumeIdentitySha256,
                ["readiness"] = bitLockerOffReadiness,
                ["mutatesSystem"] = false,
            });
            try
            {
                FakeSecurityRestorationProcessSession bitLockerSession = new(
                    pinBytes,
                    pinBytes,
                [
                    CompletedProcess(new FakeProcessDefinition(0, bitLockerOffReadback)),
                    CompletedProcess(new FakeProcessDefinition(0, bitLockerOffReadback)),
                    CompletedProcess(new FakeProcessDefinition(0, [])),
                ]);
                BitLockerRestorationObservation bitLockerRestored =
                    new WindowsSecurityRestorationPort(
                        new FakeSecurityRestorationProcessSessionFactory(
                            [bitLockerSession]))
                    .RestoreBitLockerOnceAsync(
                        bitLockerBinding,
                        manifest.ApprovedPinSetSha256,
                        CancellationToken.None).GetAwaiter().GetResult();
                Require(bitLockerRestored.Invocation ==
                    BitLockerRestorationInvocation.Succeeded);
                Require(bitLockerRestored.ActionExitCode == 0);
                Require(bitLockerSession.Requests.Count == 3);
                Require(bitLockerSession.Requests[2].Operation ==
                    FixedProcessOperation.ResumeBitLockerSystemVolume);
                Require(bitLockerSession.Requests[2].Executable ==
                    FixedExecutable.WindowsPowerShell);
                Require(bitLockerSession.Requests[2].Stdin.Length == 0);
                Require(bitLockerSession.Requests[2].Arguments.Any(argument =>
                    argument.Contains(
                        "Resume-BitLocker -MountPoint 'C:' -Confirm:$false -ErrorAction Stop | Out-Null",
                        StringComparison.Ordinal)));
                Require(!bitLockerSession.Requests[2].Arguments.Any(argument =>
                    argument.Contains(bitLockerBinding.VolumeIdentitySha256,
                        StringComparison.Ordinal)));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bitLockerOffReadback);
            }

            JsonElement bitLockerOnReadiness = Wvac.ProtectedReceipts.SelfTests
                .ReadinessForOperatorSelfTest("bitlocker-on");
            byte[] bitLockerOnReadback = JsonBytes(new Dictionary<string, object?>
            {
                ["code"] = "WVAC_PRIVATE_SECURITY_READBACK_V1",
                ["bootIdentityReadSucceeded"] = true,
                ["bootTimeUtc"] = "2026-08-22T00:03:00.0000000Z",
                ["bitLockerVolumeIdentityReadSucceeded"] = true,
                ["bitLockerVolumeIdentitySha256"] =
                    bitLockerBinding.VolumeIdentitySha256,
                ["readiness"] = bitLockerOnReadiness,
                ["mutatesSystem"] = false,
            });
            try
            {
                FakeSecurityRestorationProcessSession alreadyOnSession = new(
                    pinBytes,
                    pinBytes,
                [
                    CompletedProcess(new FakeProcessDefinition(0, bitLockerOnReadback)),
                    CompletedProcess(new FakeProcessDefinition(0, bitLockerOnReadback)),
                ]);
                BitLockerRestorationObservation alreadyOn =
                    new WindowsSecurityRestorationPort(
                        new FakeSecurityRestorationProcessSessionFactory(
                            [alreadyOnSession]))
                    .RestoreBitLockerOnceAsync(
                        bitLockerBinding,
                        manifest.ApprovedPinSetSha256,
                        CancellationToken.None).GetAwaiter().GetResult();
                Require(alreadyOn.Invocation == BitLockerRestorationInvocation.NotNeeded);
                Require(alreadyOn.ActionExitCode is null);
                Require(alreadyOnSession.Requests.Count == 2);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bitLockerOnReadback);
            }

            byte[] wrongVolumeReadback = JsonBytes(new Dictionary<string, object?>
            {
                ["code"] = "WVAC_PRIVATE_SECURITY_READBACK_V1",
                ["bootIdentityReadSucceeded"] = true,
                ["bootTimeUtc"] = "2026-08-22T00:03:00.0000000Z",
                ["bitLockerVolumeIdentityReadSucceeded"] = true,
                ["bitLockerVolumeIdentitySha256"] = new string('8', 64),
                ["readiness"] = bitLockerOffReadiness,
                ["mutatesSystem"] = false,
            });
            try
            {
                FakeSecurityRestorationProcessSession wrongVolumeSession = new(
                    pinBytes,
                    pinBytes,
                [
                    CompletedProcess(new FakeProcessDefinition(0, wrongVolumeReadback)),
                    CompletedProcess(new FakeProcessDefinition(0, wrongVolumeReadback)),
                ]);
                BitLockerRestorationObservation wrongVolume =
                    new WindowsSecurityRestorationPort(
                        new FakeSecurityRestorationProcessSessionFactory(
                            [wrongVolumeSession]))
                    .RestoreBitLockerOnceAsync(
                        bitLockerBinding,
                        manifest.ApprovedPinSetSha256,
                        CancellationToken.None).GetAwaiter().GetResult();
                Require(wrongVolume.Invocation ==
                    BitLockerRestorationInvocation.OutcomeUnknown);
                Require(wrongVolumeSession.Requests.Count == 2);
                Require(wrongVolumeSession.Requests.All(request =>
                    request.Operation ==
                        FixedProcessOperation.CollectPrivateSecurityReadback));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(wrongVolumeReadback);
            }

            byte[] firstFinalReadback = JsonBytes(new Dictionary<string, object?>
            {
                ["code"] = "WVAC_PRIVATE_SECURITY_READBACK_V1",
                ["bootIdentityReadSucceeded"] = true,
                ["bootTimeUtc"] = "2026-08-22T00:03:00.0000000Z",
                ["bitLockerVolumeIdentityReadSucceeded"] = true,
                ["bitLockerVolumeIdentitySha256"] =
                    bitLockerBinding.VolumeIdentitySha256,
                ["readiness"] = bitLockerOnReadiness,
                ["mutatesSystem"] = false,
            });
            byte[] driftedFinalReadback = JsonBytes(new Dictionary<string, object?>
            {
                ["code"] = "WVAC_PRIVATE_SECURITY_READBACK_V1",
                ["bootIdentityReadSucceeded"] = true,
                ["bootTimeUtc"] = "2026-08-22T00:03:00.0000000Z",
                ["bitLockerVolumeIdentityReadSucceeded"] = true,
                ["bitLockerVolumeIdentitySha256"] = new string('8', 64),
                ["readiness"] = bitLockerOnReadiness,
                ["mutatesSystem"] = false,
            });
            try
            {
                FakeSecurityRestorationProcessSession driftedFinalSession = new(
                    pinBytes,
                    pinBytes,
                [
                    CompletedProcess(new FakeProcessDefinition(0, firstFinalReadback)),
                    CompletedProcess(new FakeProcessDefinition(0, driftedFinalReadback)),
                ]);
                SecurityRestorationReadback driftedFinal =
                    new WindowsSecurityRestorationPort(
                        new FakeSecurityRestorationProcessSessionFactory(
                            [driftedFinalSession]))
                    .CollectReadbackAsync(
                        "bitlocker-on",
                        manifest.ApprovedPinSetSha256,
                        CancellationToken.None).GetAwaiter().GetResult();
                Require(!driftedFinal.Valid && driftedFinal.Payload is null);
                Require(driftedFinalSession.Requests.Count == 2);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(firstFinalReadback);
                CryptographicOperations.ZeroMemory(driftedFinalReadback);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pinBytes);
            CryptographicOperations.ZeroMemory(privateReadback);
            CryptographicOperations.ZeroMemory(bitLockerSuspendedReadback);
            CryptographicOperations.ZeroMemory(secureBootOffReadback);
        }
    }

    private static void WindowsFinalRestorationPortPureTests()
    {
        using Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope scope =
            Wvac.ProtectedReceipts.SelfTests
                .CreateSecurityRestorationStoreForOperatorSelfTest();
        StoredManifest manifest = scope.Facade.ReadManifest();
        ExactBitLockerRollbackBinding bitLockerBinding =
            scope.Facade.ReadExactBitLockerRollbackBinding();
        CollectorFixture fixture = new();
        byte[] privacyKey = scope.Facade.ReadDigestKey();
        try
        {
            FakeSecurityRestorationPort securityPort = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('d', 64)),
                readbackFactory: phase => new SecurityRestorationReadback(
                    true,
                    Wvac.ProtectedReceipts.SelfTests
                        .SecurityReadbackForOperatorSelfTest(phase),
                    bitLockerBinding.VolumeIdentitySha256));
            FakePreflightSession session = fixture.CreateSession(privacyKey);
            FakePreflightSessionFactory factory = new(session);
            WindowsFinalRestorationPort port = new(securityPort, factory);
            FinalRestorationEvidence evidence = port.CollectAsync(
                manifest,
                bitLockerBinding.VolumeIdentitySha256,
                privacyKey,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(evidence.Valid && evidence.Payload is not null);
            Require(securityPort.ReadbackCount == 1);
            Require(factory.CallCount == 1);
            Require(session.Disposed);
            Require(session.Calls.SequenceEqual(
            [
                PreflightProcessStep.OrdinarySnapshotBefore,
                PreflightProcessStep.OrdinaryAudioSmoke,
                PreflightProcessStep.OrdinarySnapshotAfter,
                PreflightProcessStep.OrdinaryObserver,
            ]));
            Require(session.KeyChecks.Count == 4);
            Require(session.KeyChecks[0].KeyLength == 32 &&
                session.KeyChecks[0].MatchedExpectedKey);
            Require(session.KeyChecks[1].KeyLength == 0 &&
                session.KeyChecks[1].MatchedExpectedKey);
            Require(session.KeyChecks[2].KeyLength == 32 &&
                session.KeyChecks[2].MatchedExpectedKey);
            Require(session.KeyChecks[3].KeyLength == 0 &&
                session.KeyChecks[3].MatchedExpectedKey);

            JsonElement payload = evidence.Payload ??
                throw new InvalidOperationException();
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                payload,
                "schema",
                "securityReadback",
                "bitLockerVolumeIdentitySha256",
                "audioSnapshotFirst",
                "audioSnapshotFirstExitCode",
                "audioSnapshotSecond",
                "audioSnapshotSecondExitCode",
                "sourcePinSamples",
                "ordinaryAudioSmokeEvidenceSha256",
                "ordinaryAudioSmokeEvidence");
            Require(StrictJson.RequireString(value["schema"], 64) ==
                "WVAC_PROTECTED_FINAL_RESTORATION_V2");
            Require(ManifestV2.ValidateSecurityReadback(
                value["securityReadback"],
                "bitlocker-on",
                manifest.SecurityBaseline,
                manifest.ApprovedPinSetSha256).Passed);
            Require(ManifestInput.RequireSha256(
                value["bitLockerVolumeIdentitySha256"]) ==
                    bitLockerBinding.VolumeIdentitySha256);
            Require(ManifestV2.AudioSnapshotPairMatchesBaseline(
                value["audioSnapshotFirst"],
                value["audioSnapshotSecond"],
                manifest.AudioBaseline));
            ManifestV2.ValidateApprovedPinPair(
                value["sourcePinSamples"],
                manifest.ApprovedPinSetSha256,
                Reason.InvalidRequest);
            Require(ManifestInput.RequireSha256(
                value["ordinaryAudioSmokeEvidenceSha256"]) ==
                ManifestV2.ValidateOrdinaryAudioSmokeEvidence(
                    value["ordinaryAudioSmokeEvidence"],
                    manifest.AudioBaseline,
                    Reason.InvalidRequest));

            FakeSecurityRestorationPort driftedSecurityPort = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('f', 64)),
                readbackFactory: phase => new SecurityRestorationReadback(
                    true,
                    Wvac.ProtectedReceipts.SelfTests
                        .SecurityReadbackForOperatorSelfTest(phase),
                    new string('8', 64)));
            FakePreflightSessionFactory unopenedFactory = new(
                fixture.CreateSession(privacyKey));
            FinalRestorationEvidence drifted =
                new WindowsFinalRestorationPort(
                    driftedSecurityPort,
                    unopenedFactory).CollectAsync(
                        manifest,
                        bitLockerBinding.VolumeIdentitySha256,
                        privacyKey,
                        CancellationToken.None).GetAwaiter().GetResult();
            Require(!drifted.Valid && drifted.Payload is null);
            Require(driftedSecurityPort.ReadbackCount == 1);
            Require(unopenedFactory.CallCount == 0);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privacyKey);
        }

        CollectorFixture rejectedFixture = new();
        byte[] rejectedKey = scope.Facade.ReadDigestKey();
        try
        {
            FakeSecurityRestorationPort securityPort = new(
                new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.Succeeded,
                    0,
                    new string('e', 64)),
                readbackFactory: phase => new SecurityRestorationReadback(
                    true,
                    Wvac.ProtectedReceipts.SelfTests
                        .SecurityReadbackForOperatorSelfTest(phase),
                    bitLockerBinding.VolumeIdentitySha256));
            FakePreflightSession rejectedSession = rejectedFixture.CreateSession(
                rejectedKey,
                failureStep: PreflightProcessStep.OrdinaryAudioSmoke);
            FakePreflightSessionFactory rejectedFactory = new(rejectedSession);
            WindowsFinalRestorationPort rejectedPort = new(
                securityPort,
                rejectedFactory);
            FinalRestorationEvidence rejected = rejectedPort.CollectAsync(
                manifest,
                bitLockerBinding.VolumeIdentitySha256,
                rejectedKey,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!rejected.Valid && rejected.Payload is null);
            Require(rejectedFactory.CallCount == 1);
            Require(rejectedSession.Disposed);
            Require(rejectedSession.Calls.SequenceEqual(
            [
                PreflightProcessStep.OrdinarySnapshotBefore,
                PreflightProcessStep.OrdinaryAudioSmoke,
            ]));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rejectedKey);
        }
    }

    private static void WindowsCertificateRollbackPortPureTests()
    {
        using Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
            Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial);
        ExactRollbackSelector selector = scope.Facade.ReadExactRollbackSelector(
            "create-test-certificate");

        FakeCertificateRollbackNativeApi exactNative = CertificateNative(
            CertificateArtifactReadbackState.Exact,
            CertificateArtifactReadbackState.Absent);
        CertificateRollbackObservation exact = new WindowsCertificateRollbackPort(exactNative)
            .RemoveOnceAndReadBack(selector);
        Require(exact.Invocation == CertificateRollbackInvocation.Succeeded);
        Require(exact.ActionExitCode == 0);
        Require(exact.ReadbackState == CertificateReadbackState.Absent);
        Require(ContractPatterns.IsSha256(exact.ReadbackSha256));
        Require(exactNative.RemoveOrder.SequenceEqual(
            new[]
            {
                CertificateRollbackArtifact.TrustedPublisher,
                CertificateRollbackArtifact.Root,
                CertificateRollbackArtifact.My,
                CertificateRollbackArtifact.CngKey,
            }));
        Require(exactNative.ReadOrder.SequenceEqual(
            new[]
            {
                CertificateRollbackArtifact.TrustedPublisher,
                CertificateRollbackArtifact.Root,
                CertificateRollbackArtifact.My,
                CertificateRollbackArtifact.CngKey,
                CertificateRollbackArtifact.TrustedPublisher,
                CertificateRollbackArtifact.Root,
                CertificateRollbackArtifact.My,
                CertificateRollbackArtifact.CngKey,
            }));
        Require(exactNative.SelectorMatched);
        Require(exact.ToString() == nameof(CertificateRollbackObservation));

        FakeCertificateRollbackNativeApi absentNative = CertificateNative(
            CertificateArtifactReadbackState.Absent,
            CertificateArtifactReadbackState.Absent);
        CertificateRollbackObservation absent = new WindowsCertificateRollbackPort(absentNative)
            .RemoveOnceAndReadBack(selector);
        Require(absent.Invocation == CertificateRollbackInvocation.NotNeeded);
        Require(absent.ActionExitCode is null);
        Require(absent.ReadbackState == CertificateReadbackState.Absent);
        Require(absentNative.RemoveOrder.Count == 0);

        FakeCertificateRollbackNativeApi partialNative = new(
            new Dictionary<CertificateRollbackArtifact,
                IEnumerable<CertificateArtifactReadback>>
            {
                [CertificateRollbackArtifact.TrustedPublisher] =
                [
                    new CertificateArtifactReadback(
                        CertificateArtifactReadbackState.SelectorMismatch,
                        MatchCount: 2),
                    new CertificateArtifactReadback(
                        CertificateArtifactReadbackState.SelectorMismatch,
                        MatchCount: 2),
                ],
                [CertificateRollbackArtifact.Root] = ExactThenAbsent(),
                [CertificateRollbackArtifact.My] = ExactThenAbsent(),
                [CertificateRollbackArtifact.CngKey] = ExactThenAbsent(),
            },
            SuccessfulCertificateRemovals());
        CertificateRollbackObservation partial = new WindowsCertificateRollbackPort(partialNative)
            .RemoveOnceAndReadBack(selector);
        Require(partial.Invocation == CertificateRollbackInvocation.Failed);
        Require(partial.ReadbackState == CertificateReadbackState.SelectorMismatch);
        Require(partialNative.RemoveOrder.SequenceEqual(
            new[]
            {
                CertificateRollbackArtifact.Root,
                CertificateRollbackArtifact.My,
                CertificateRollbackArtifact.CngKey,
            }));

        Dictionary<CertificateRollbackArtifact, CertificateArtifactRemoval> uncertainRemoval =
            SuccessfulCertificateRemovals();
        uncertainRemoval[CertificateRollbackArtifact.TrustedPublisher] =
            new CertificateArtifactRemoval(
                CertificateArtifactRemovalState.OutcomeUnknown);
        FakeCertificateRollbackNativeApi uncertainNative = new(
            CertificateReadbackQueues(
                CertificateArtifactReadbackState.Exact,
                CertificateArtifactReadbackState.Absent),
            uncertainRemoval);
        CertificateRollbackObservation uncertain =
            new WindowsCertificateRollbackPort(uncertainNative)
                .RemoveOnceAndReadBack(selector);
        Require(uncertain.Invocation == CertificateRollbackInvocation.OutcomeUnknown);
        Require(uncertain.ReadbackState == CertificateReadbackState.Absent);

        Dictionary<CertificateRollbackArtifact,
            IEnumerable<CertificateArtifactReadback>> keyMismatchReadbacks =
                CertificateReadbackQueues(
                    CertificateArtifactReadbackState.Exact,
                    CertificateArtifactReadbackState.Absent);
        keyMismatchReadbacks[CertificateRollbackArtifact.CngKey] =
        [
            new CertificateArtifactReadback(
                CertificateArtifactReadbackState.Exact,
                MatchCount: 1,
                KeyPublicSha256: new string('b', 64)),
            new CertificateArtifactReadback(
                CertificateArtifactReadbackState.Exact,
                MatchCount: 1,
                KeyPublicSha256: new string('b', 64)),
        ];
        FakeCertificateRollbackNativeApi keyMismatchNative = new(
            keyMismatchReadbacks,
            SuccessfulCertificateRemovals());
        CertificateRollbackObservation keyMismatch =
            new WindowsCertificateRollbackPort(keyMismatchNative)
                .RemoveOnceAndReadBack(selector);
        Require(keyMismatch.Invocation == CertificateRollbackInvocation.Failed);
        Require(keyMismatch.ReadbackState == CertificateReadbackState.SelectorMismatch);
        Require(!keyMismatchNative.RemoveOrder.Contains(
            CertificateRollbackArtifact.CngKey));

        Dictionary<CertificateRollbackArtifact,
            IEnumerable<CertificateArtifactReadback>> orphanKeyReadbacks =
                CertificateReadbackQueues(
                    CertificateArtifactReadbackState.Absent,
                    CertificateArtifactReadbackState.Absent);
        orphanKeyReadbacks[CertificateRollbackArtifact.CngKey] =
            ReadbackPair(
                CertificateArtifactReadbackState.Exact,
                CertificateArtifactReadbackState.Exact);
        FakeCertificateRollbackNativeApi orphanKeyNative = new(
            orphanKeyReadbacks,
            SuccessfulCertificateRemovals());
        CertificateRollbackObservation orphanKey =
            new WindowsCertificateRollbackPort(orphanKeyNative)
                .RemoveOnceAndReadBack(selector);
        Require(orphanKey.Invocation == CertificateRollbackInvocation.Failed);
        Require(orphanKey.ReadbackState == CertificateReadbackState.SelectorMismatch);
        Require(!orphanKeyNative.RemoveOrder.Contains(
            CertificateRollbackArtifact.CngKey));

        ExactRollbackSelector keyOnlySelector = CertificateSelectorWithData(
            selector,
            PartialCertificateSelectorData(selector, keyOnly: true));
        FakeCertificateRollbackNativeApi keyOnlyNative = new(
            new Dictionary<CertificateRollbackArtifact,
                IEnumerable<CertificateArtifactReadback>>
            {
                [CertificateRollbackArtifact.CngKey] = ExactThenAbsent(),
            },
            SuccessfulCertificateRemovals());
        CertificateRollbackObservation keyOnly =
            new WindowsCertificateRollbackPort(keyOnlyNative)
                .RemoveOnceAndReadBack(keyOnlySelector);
        Require(keyOnly.Invocation == CertificateRollbackInvocation.Succeeded);
        Require(keyOnly.ReadbackState == CertificateReadbackState.Absent);
        Require(keyOnlyNative.ReadOrder.SequenceEqual(
            new[]
            {
                CertificateRollbackArtifact.CngKey,
                CertificateRollbackArtifact.CngKey,
            }));
        Require(keyOnlyNative.RemoveOrder.SequenceEqual(
            new[] { CertificateRollbackArtifact.CngKey }));

        JsonElement originalData = selector.CloneJsonElement().GetProperty("selectorData");
        ExactRollbackSelector wrongScope = CertificateSelectorWithData(
            selector,
            new Dictionary<string, object?>
            {
                ["subject"] = originalData.GetProperty("subject"),
                ["friendlyName"] = originalData.GetProperty("friendlyName"),
                ["thumbprint"] = originalData.GetProperty("thumbprint"),
                ["publicDerSha256"] = originalData.GetProperty("publicDerSha256"),
                ["keyContainerSha256"] = originalData.GetProperty("keyContainerSha256"),
                ["storeSetSha256"] = new string('b', 64),
            });
        FakeCertificateRollbackNativeApi rejectedNative = new(
            new Dictionary<CertificateRollbackArtifact,
                IEnumerable<CertificateArtifactReadback>>(),
            new Dictionary<CertificateRollbackArtifact, CertificateArtifactRemoval>());
        ExpectReason(
            () => new WindowsCertificateRollbackPort(rejectedNative)
                .RemoveOnceAndReadBack(wrongScope),
            OperatorReason.ProcessRejected);
        Require(rejectedNative.ReadOrder.Count == 0);
        Require(rejectedNative.RemoveOrder.Count == 0);
    }

    private static FakeCertificateRollbackNativeApi CertificateNative(
        CertificateArtifactReadbackState before,
        CertificateArtifactReadbackState after) => new(
            CertificateReadbackQueues(before, after),
            SuccessfulCertificateRemovals());

    private static Dictionary<CertificateRollbackArtifact,
        IEnumerable<CertificateArtifactReadback>> CertificateReadbackQueues(
            CertificateArtifactReadbackState before,
            CertificateArtifactReadbackState after) => new()
    {
        [CertificateRollbackArtifact.TrustedPublisher] = ReadbackPair(before, after),
        [CertificateRollbackArtifact.Root] = ReadbackPair(before, after),
        [CertificateRollbackArtifact.My] = ReadbackPair(before, after),
        [CertificateRollbackArtifact.CngKey] = ReadbackPair(before, after),
    };

    private static CertificateArtifactReadback[] ExactThenAbsent() =>
        ReadbackPair(
            CertificateArtifactReadbackState.Exact,
            CertificateArtifactReadbackState.Absent);

    private static CertificateArtifactReadback[] ReadbackPair(
        CertificateArtifactReadbackState before,
        CertificateArtifactReadbackState after) =>
    [
        new CertificateArtifactReadback(
            before,
            before == CertificateArtifactReadbackState.Absent ? 0 : 1,
            before == CertificateArtifactReadbackState.Exact
                ? new string('a', 64)
                : null),
        new CertificateArtifactReadback(
            after,
            after == CertificateArtifactReadbackState.Absent ? 0 : 1,
            after == CertificateArtifactReadbackState.Exact
                ? new string('a', 64)
                : null),
    ];

    private static Dictionary<CertificateRollbackArtifact, CertificateArtifactRemoval>
        SuccessfulCertificateRemovals() => new()
    {
        [CertificateRollbackArtifact.TrustedPublisher] = new(
            CertificateArtifactRemovalState.Succeeded),
        [CertificateRollbackArtifact.Root] = new(
            CertificateArtifactRemovalState.Succeeded),
        [CertificateRollbackArtifact.My] = new(
            CertificateArtifactRemovalState.Succeeded),
        [CertificateRollbackArtifact.CngKey] = new(
            CertificateArtifactRemovalState.Succeeded),
    };

    private static ExactRollbackSelector CertificateSelectorWithData(
        ExactRollbackSelector selector,
        object selectorData)
    {
        JsonElement original = selector.CloneJsonElement();
        return new ExactRollbackSelector(StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = original.GetProperty("schema"),
            ["runId"] = original.GetProperty("runId"),
            ["manifestSha256"] = original.GetProperty("manifestSha256"),
            ["forwardId"] = original.GetProperty("forwardId"),
            ["inverseId"] = original.GetProperty("inverseId"),
            ["targetScopeSha256"] = original.GetProperty("targetScopeSha256"),
            ["sourceAndPackageBindingSha256"] =
                original.GetProperty("sourceAndPackageBindingSha256"),
            ["selectorType"] = original.GetProperty("selectorType"),
            ["selectorData"] = selectorData,
        }));
    }

    private static Dictionary<string, object?> PartialCertificateSelectorData(
        ExactRollbackSelector selector,
        bool keyOnly)
    {
        string runId = selector.CloneJsonElement().GetProperty("runId").GetString()!;
        string keyName = BindingDigests.CertificateKeyContainerName(runId);
        return new Dictionary<string, object?>
        {
            ["realization"] = "partial",
            ["subject"] = $"CN=WVAC Test {runId}",
            ["friendlyName"] = $"WVAC Test {runId}",
            ["keyStorageProvider"] = "Microsoft Software Key Storage Provider",
            ["machineKey"] = true,
            ["keyContainerName"] = keyName,
            ["keyContainerSha256"] = BindingDigests.Utf8(keyName),
            ["keyPresent"] = keyOnly,
            ["myStorePresent"] = false,
            ["rootStorePresent"] = false,
            ["trustedPublisherStorePresent"] = false,
            ["thumbprint"] = null,
            ["publicDerSha256"] = null,
            ["cleanupOrder"] = new[] { "TrustedPublisher", "Root", "My", "CngKey" },
        };
    }

    private static RootDeviceRollbackObservation RootDeviceReconciledObservation() => new(
        RootDeviceRollbackInvocation.Succeeded,
        Win32ErrorCode: 0,
        RebootRequired: false,
        RootDeviceReadbackState.Absent,
        ReadbackSha256: new string('a', 64));

    private static DriverPackageRollbackObservation DriverPackageReconciledObservation() => new(
        DriverPackageRollbackInvocation.Succeeded,
        ActionExitCode: 0,
        RebootRequired: false,
        DriverPackageReadbackState.Absent,
        ReadbackSha256: new string('f', 64));

    private static CertificateRollbackObservation CertificateReconciledObservation() => new(
        CertificateRollbackInvocation.Succeeded,
        ActionExitCode: 0,
        CertificateReadbackState.Absent,
        ReadbackSha256: new string('e', 64));

    private static void AdvanceSecurityRestorationToFinal(
        Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope scope,
        ProductionProofWorkflowDriver driver)
    {
        ProductionProofWorkflowAction[] actions =
        [
            ProductionProofWorkflowAction.RollbackSignedAssets,
            ProductionProofWorkflowAction.RollbackTestSigningAndSecureBoot,
            ProductionProofWorkflowAction.VerifyRequiredTestSigningRestoration,
            ProductionProofWorkflowAction.ReconcilePendingSecureBootRollback,
            ProductionProofWorkflowAction.RollbackBitLocker,
            ProductionProofWorkflowAction.VerifyRequiredBitLockerRestoration,
        ];
        foreach (ProductionProofWorkflowAction action in actions)
        {
            RecoverySnapshot before = scope.Facade.Verify();
            Require(ProductionProofWorkflowDispatch.Select(before).Action == action);
            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(result.Succeeded);
        }
        Require(ProductionProofWorkflowDispatch.Select(scope.Facade.Verify()).Action ==
            ProductionProofWorkflowAction.RecordFinalRestoration);
    }

    private static void AdvanceToRootDeviceRollback(
        Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope,
        ProductionProofWorkflowDriver driver)
    {
        RecoverySnapshot beforeAbort = scope.Facade.Verify();
        Require(ProductionProofWorkflowDispatch.Select(beforeAbort).Action ==
            ProductionProofWorkflowAction.RecordInterruptedTrialAbort);
        WorkflowStepResult aborted = driver.AdvanceAsync(
            scope.Facade,
            beforeAbort,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!aborted.Succeeded);
        Require(aborted.Reason == OperatorReason.EvidenceGateFailed);
        Require(aborted.Stop == ProductionProofAdvanceStop.FirstFailure);
        Require(ProductionProofWorkflowDispatch.Select(scope.Facade.Verify()).Action ==
            ProductionProofWorkflowAction.RollbackRootDevice);
    }

    private static void ProductionWiringGuardTests(
        IProofWorkflowDriver productionWorkflowDriver,
        IEphemeralProcessSafetyReader productionProcessSafetyReader)
    {
        Require(productionWorkflowDriver.GetType() ==
            typeof(ProductionProofWorkflowDriver));
        Require(((ProductionProofWorkflowDriver)productionWorkflowDriver)
            .UsesExactExecutor<ProductionReceiptStoreStepExecutor>());
        Require(((ProductionProofWorkflowDriver)productionWorkflowDriver)
            .UsesExactWindowsRootDeviceRollbackPort());
        Require(((ProductionProofWorkflowDriver)productionWorkflowDriver)
            .UsesExactWindowsDriverPackageRollbackPort());
        Require(((ProductionProofWorkflowDriver)productionWorkflowDriver)
            .UsesExactWindowsCertificateCreationPort());
        Require(((ProductionProofWorkflowDriver)productionWorkflowDriver)
            .UsesExactWindowsSignedAssetsCreationPort());
        Require(((ProductionProofWorkflowDriver)productionWorkflowDriver)
            .UsesExactWindowsBitLockerSuspensionPort());
        Require(((ProductionProofWorkflowDriver)productionWorkflowDriver)
            .UsesExactWindowsCertificateRollbackPort());
        Require(((ProductionProofWorkflowDriver)productionWorkflowDriver)
            .UsesExactWindowsSecurityRestorationPort());
        Require(((ProductionProofWorkflowDriver)productionWorkflowDriver)
            .UsesExactWindowsFinalRestorationPort());
        Require(((ProductionProofWorkflowDriver)productionWorkflowDriver)
            .UsesExactProductionInstallWindowSessionFactory());
        Require(((ProductionProofWorkflowDriver)productionWorkflowDriver)
            .UsesExactProductionTrialSessionFactory());
        Require(((ProductionProofWorkflowDriver)productionWorkflowDriver)
            .UsesExactProductionProcessSafetyState(
                productionProcessSafetyReader));
        Require(productionProcessSafetyReader.GetType() ==
            typeof(ProductionEphemeralProcessSafetyState));

        EphemeralProcessSafetyState safety = productionProcessSafetyReader.Read();
        Require(safety.ReadSucceeded);
        Require(!safety.MutationMayHaveOccurred);
        Require(!safety.ProcessMayBeAlive);

        ProductionWiringGuard.RequirePreApprovalComposition(
            productionWorkflowDriver,
            productionProcessSafetyReader);
        ExpectReason(
            () => ProductionWiringGuard.RequirePreApprovalComposition(
                new ProductionProofWorkflowDriver(
                    new ProductionReceiptStoreStepExecutor(
                        new WindowsRootDeviceRollbackPort(),
                        new WindowsDriverPackageRollbackPort(),
                        new WindowsCertificateRollbackPort(),
                        new WindowsSecurityRestorationPort(),
                        new WindowsFinalRestorationPort(),
                        new WindowsCertificateCreationPort(),
                        new WindowsSignedAssetsCreationPort(),
                        new WindowsBitLockerSuspensionPort(),
                        new FakeInstallWindowSessionFactory())),
                new ProductionEphemeralProcessSafetyState()),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => ProductionWiringGuard.RequirePreApprovalComposition(
                new UnavailableProofWorkflowDriver(),
                new ProductionEphemeralProcessSafetyState()),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => ProductionWiringGuard.RequirePreApprovalComposition(
                new ProductionProofWorkflowDriver(
                    new ProductionReceiptStoreStepExecutor(
                        new WindowsRootDeviceRollbackPort(),
                        new WindowsDriverPackageRollbackPort(),
                        new WindowsCertificateRollbackPort(),
                        new WindowsSecurityRestorationPort(),
                        new WindowsFinalRestorationPort(),
                        new WindowsCertificateCreationPort(),
                        new WindowsSignedAssetsCreationPort(),
                        new FakeBitLockerSuspensionPort())),
                new ProductionEphemeralProcessSafetyState()),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => ProductionWiringGuard.RequirePreApprovalComposition(
                new ProductionProofWorkflowDriver(
                    new ProductionReceiptStoreStepExecutor(
                        new WindowsRootDeviceRollbackPort(),
                        new FakeDriverPackageRollbackPort(
                            DriverPackageReconciledObservation()))),
                new ProductionEphemeralProcessSafetyState()),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => ProductionWiringGuard.RequirePreApprovalComposition(
                new ProductionProofWorkflowDriver(
                    new ProductionReceiptStoreStepExecutor(
                        new WindowsRootDeviceRollbackPort(),
                        new WindowsDriverPackageRollbackPort(),
                        new WindowsCertificateRollbackPort(),
                        new WindowsSecurityRestorationPort(),
                        new WindowsFinalRestorationPort(),
                        new FakeCertificateCreationPort(
                            CompleteCertificateCreationObservation()))),
                new ProductionEphemeralProcessSafetyState()),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => ProductionWiringGuard.RequirePreApprovalComposition(
                new ProductionProofWorkflowDriver(
                    new ProductionReceiptStoreStepExecutor(
                        new WindowsRootDeviceRollbackPort(),
                        new WindowsDriverPackageRollbackPort(),
                        new WindowsCertificateRollbackPort(),
                        new WindowsSecurityRestorationPort(),
                        new FakeFinalRestorationPort(
                            FinalRestorationEvidence.Unknown))),
                new ProductionEphemeralProcessSafetyState()),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => ProductionWiringGuard.RequirePreApprovalComposition(
                new ProductionProofWorkflowDriver(
                    new ProductionReceiptStoreStepExecutor(
                        new WindowsRootDeviceRollbackPort(),
                        new WindowsDriverPackageRollbackPort(),
                        new FakeCertificateRollbackPort(
                            CertificateReconciledObservation()))),
                new ProductionEphemeralProcessSafetyState()),
            OperatorReason.ProcessRejected);
        FakeCertificateRollbackNativeApi fakeCertificateNative = CertificateNative(
            CertificateArtifactReadbackState.Absent,
            CertificateArtifactReadbackState.Absent);
        ExpectReason(
            () => ProductionWiringGuard.RequirePreApprovalComposition(
                new ProductionProofWorkflowDriver(
                    new ProductionReceiptStoreStepExecutor(
                        new WindowsRootDeviceRollbackPort(),
                        new WindowsDriverPackageRollbackPort(),
                        new WindowsCertificateRollbackPort(fakeCertificateNative))),
                new ProductionEphemeralProcessSafetyState()),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => ProductionWiringGuard.RequirePreApprovalComposition(
                new ProductionProofWorkflowDriver(
                    new ProductionReceiptStoreStepExecutor(
                        new WindowsRootDeviceRollbackPort(),
                        new WindowsDriverPackageRollbackPort(
                            new FakeDriverPackageRollbackProcessSessionFactory(
                                new FakeDriverPackageRollbackProcessSession([])),
                            new FakeInstalledDriverPackageReader(
                                [DriverPackageReadbackState.Unknown])))),
                new ProductionEphemeralProcessSafetyState()),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => ProductionWiringGuard.RequirePreApprovalComposition(
                new ProductionProofWorkflowDriver(
                    new UnavailableProductionProofStepExecutor()),
                new ProductionEphemeralProcessSafetyState()),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => ProductionWiringGuard.RequirePreApprovalComposition(
                new ProductionProofWorkflowDriver(
                    new ProductionReceiptStoreStepExecutor()),
                new UnavailableEphemeralProcessSafetyReader()),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => ProductionWiringGuard.RequirePreApprovalComposition(
                new ProductionProofWorkflowDriver(
                    new ProductionReceiptStoreStepExecutor(
                        new FakeRootDeviceRollbackPort(new RootDeviceRollbackObservation(
                            RootDeviceRollbackInvocation.OutcomeUnknown,
                            Win32ErrorCode: null,
                            RebootRequired: false,
                            RootDeviceReadbackState.Unknown,
                            ReadbackSha256: new string('a', 64))))),
                new ProductionEphemeralProcessSafetyState()),
            OperatorReason.ProcessRejected);
        FakeRootDeviceNativeApi fakeNative = new(
            [new RootDeviceNativeReadback(RootDeviceReadbackState.Absent, 433)],
            new RootDeviceNativeRemoval(
                RootDeviceRollbackInvocation.NotNeeded,
                Win32ErrorCode: null,
                RebootRequired: false));
        ExpectReason(
            () => ProductionWiringGuard.RequirePreApprovalComposition(
                new ProductionProofWorkflowDriver(
                    new ProductionReceiptStoreStepExecutor(
                        new WindowsRootDeviceRollbackPort(fakeNative))),
                new ProductionEphemeralProcessSafetyState()),
            OperatorReason.ProcessRejected);
    }

    private static void ProductionReceiptStoreStepExecutorTests()
    {
        ProductionReceiptStoreStepExecutor executor = new();
        ProductionProofWorkflowAction[] supported =
        [
            ProductionProofWorkflowAction.RecordFailureAbort,
            ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort,
            ProductionProofWorkflowAction.RecordInterruptedTrialAbort,
        ];
        foreach (ProductionProofWorkflowAction action in supported)
        {
            using TempReceiptScope scope = new();
            InitializeReceipt(scope, out _);
            RecoverySnapshot before = scope.Facade.Verify();
            ProductionProofExecutionOutcome outcome = executor.ExecuteAsync(
                scope.Facade,
                action,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = scope.Facade.Verify();
            Require(!outcome.Succeeded);
            Require(outcome.Reason == OperatorReason.EvidenceGateFailed);
            Require(outcome.Stop == ProductionProofAdvanceStop.FirstFailure);
            // This direct facade test proves the fixed payload/append protocol.
            // The fresh initialized state selects CreateTestCertificate, so the
            // driver must reject this deliberately mismatched action/state pair.
            Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                action,
                before,
                after,
                outcome));
            Require(after.Aborted);
            Require(!after.ForwardAllowed);
            Require(after.RestorationRequired);
            Require(after.Phase == nameof(ProductionProofWorkflowPhase.Rollback));
        }

        using (TempReceiptScope scope = new())
        {
            InitializeReceipt(scope, out _);
            FakeCertificateCreationPort creationPort = new(
                CompleteCertificateCreationObservation());
            ProductionReceiptStoreStepExecutor creationExecutor = new(creationPort);
            RecoverySnapshot before = scope.Facade.Verify();
            Require(ProductionProofWorkflowDispatch.Select(before).Action ==
                ProductionProofWorkflowAction.CreateTestCertificate);
            ProductionProofExecutionOutcome outcome = creationExecutor.ExecuteAsync(
                scope.Facade,
                ProductionProofWorkflowAction.CreateTestCertificate,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = scope.Facade.Verify();
            Require(outcome.Succeeded);
            Require(outcome.Reason == OperatorReason.Ok);
            Require(outcome.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                ProductionProofWorkflowAction.CreateTestCertificate,
                before,
                after,
                outcome));
            Require(after.Phase == nameof(ProductionProofWorkflowPhase.SignedAssetsStarted));
            Require(creationPort.CreateCallCount == 1);
            Require(creationPort.ReadCallCount == 0);
        }

        using (TempReceiptScope scope = new())
        {
            InitializeReceipt(scope, out _);
            RecoverySnapshot before = scope.Facade.Verify();
            scope.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate;
            ProductionProofExecutionOutcome outcome = executor.ExecuteAsync(
                scope.Facade,
                ProductionProofWorkflowAction.RecordFailureAbort,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = scope.Facade.Verify();
            Require(!outcome.Succeeded);
            Require(outcome.Reason == OperatorReason.StateUnavailable);
            Require(outcome.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                ProductionProofWorkflowAction.RecordFailureAbort,
                before,
                after,
                outcome));
            Require(!after.Aborted);
        }

        using (TempReceiptScope scope = new())
        {
            InitializeReceipt(scope, out _);
            RecoverySnapshot before = scope.Facade.Verify();
            scope.Store.CrashPoint = AtomicWriteCrashPoint.BeforeCommitTempCreate;
            ProductionProofExecutionOutcome outcome = executor.ExecuteAsync(
                scope.Facade,
                ProductionProofWorkflowAction.RecordInterruptedTrialAbort,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = scope.Facade.Verify();
            Require(!outcome.Succeeded);
            Require(outcome.Reason == OperatorReason.StateUnavailable);
            Require(outcome.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            // The terminal intent is recovered as an exact receipt-failure
            // abort, but this direct test does not model a reachable trial state.
            Require(!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                ProductionProofWorkflowAction.RecordInterruptedTrialAbort,
                before,
                after,
                outcome));
            Require(after.Aborted);
            Require(!after.ForwardAllowed);
            Require(after.RestorationRequired);
            Require(after.Phase == nameof(ProductionProofWorkflowPhase.Rollback));
        }
    }

    private static void ProductionJournalAbortDriverIntegrationTests()
    {
        (
            Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture Fixture,
            ProductionProofWorkflowAction AbortAction,
            ProductionProofWorkflowAction RollbackAction,
            ProductionProofWorkflowAction NextAction)[] cases =
        [
            (
                Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.FailureRecorded,
                ProductionProofWorkflowAction.RecordFailureAbort,
                ProductionProofWorkflowAction.RollbackCertificate,
                ProductionProofWorkflowAction.RecordFinalRestoration),
            (
                Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture
                    .InterruptedInstallWindow,
                ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort,
                ProductionProofWorkflowAction.RollbackCertificate,
                ProductionProofWorkflowAction.RollbackSignedAssets),
        ];

        foreach (var testCase in cases)
        {
            using Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
                Wvac.ProtectedReceipts.SelfTests
                    .CreateJournalAbortStoreForOperatorSelfTest(testCase.Fixture);
            FakeCertificateRollbackPort certificatePort = new(
                CertificateReconciledObservation());
            ProductionProofWorkflowDriver driver = CertificateRollbackDriver(
                certificatePort);
            RecoverySnapshot before = scope.Facade.Verify();
            Require(ProductionProofWorkflowDispatch.Select(before).Action ==
                testCase.AbortAction);
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!result.Succeeded);
            Require(result.Reason == OperatorReason.EvidenceGateFailed);
            Require(result.Stop == ProductionProofAdvanceStop.FirstFailure);

            RecoverySnapshot after = scope.Facade.Verify();
            Require(after.Aborted);
            Require(!after.ForwardAllowed);
            Require(after.RestorationRequired);
            Require(after.Phase == nameof(ProductionProofWorkflowPhase.Rollback));
            Require(scope.RecordCount > recordCountBefore);
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                testCase.RollbackAction);

            int recordCountAfterAbort = scope.RecordCount;
            WorkflowStepResult repeated = driver.AdvanceAsync(
                scope.Facade,
                after,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(repeated.Succeeded);
            Require(repeated.Reason == OperatorReason.Ok);
            Require(repeated.Stop == ProductionProofAdvanceStop.StepBoundary);
            Require(certificatePort.CallCount == 1);
            Require(scope.RecordCount == recordCountAfterAbort + 2);
            RecoverySnapshot replayed = scope.Facade.Verify();
            Require(replayed.Aborted);
            Require(ProductionProofWorkflowDispatch.Select(replayed).Action ==
                testCase.NextAction);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
            Wvac.ProtectedReceipts.SelfTests.CreateJournalAbortStoreForOperatorSelfTest(
                Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortFixture.InterruptedTrial))
        {
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor());
            RecoverySnapshot before = scope.Facade.Verify();
            Require(ProductionProofWorkflowDispatch.Select(before).Action ==
                ProductionProofWorkflowAction.RecordInterruptedTrialAbort);
            int recordCountBefore = scope.RecordCount;
            scope.Store.CrashPoint = AtomicWriteCrashPoint.BeforeCommitTempCreate;

            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!result.Succeeded);
            Require(result.Reason == OperatorReason.StateUnavailable);
            Require(result.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);

            RecoverySnapshot after = scope.Facade.Verify();
            Require(after.Aborted);
            Require(!after.ForwardAllowed);
            Require(after.RestorationRequired);
            Require(after.Phase == nameof(ProductionProofWorkflowPhase.Rollback));
            Require(scope.RecordCount > recordCountBefore);
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.RollbackRootDevice);
        }
    }

    private static void ProductionAssetInvariantAbortDriverIntegrationTests()
    {
        static void VerifyCase(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture fixture,
            ProductionReceiptStoreStepExecutor executor,
            string? expectedForward,
            ProductionProofWorkflowAction expectedNext,
            Action<ReceiptOperatorFacade>? verifyTypedReadback = null)
        {
            using Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
                Wvac.ProtectedReceipts.SelfTests
                    .CreateAssetInvariantAbortStoreForOperatorSelfTest(fixture);
            ProductionProofWorkflowDriver driver = new(executor);
            RecoverySnapshot before = scope.Facade.Verify();
            Require(ProductionProofWorkflowDispatch.Select(before).Action ==
                ProductionProofWorkflowAction.RecordAssetInvariantAbort);
            verifyTypedReadback?.Invoke(scope.Facade);
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!result.Succeeded);
            Require(result.Reason == OperatorReason.EvidenceGateFailed);
            Require(result.Stop == ProductionProofAdvanceStop.FirstFailure);

            RecoverySnapshot after = scope.Facade.Verify();
            Require(scope.RecordCount == recordCountBefore + 2);
            Require(!after.ForwardAllowed && after.RestorationRequired);
            Require(after.Phase == nameof(ProductionProofWorkflowPhase.Rollback));
            Require(after.DigestKeyAssetState == "absent" &&
                !after.DigestKeyAssetPresent);
            if (expectedForward is null)
            {
                Require(after.Aborted && !after.FailureRecorded);
                Require(after.ActiveMutationIds.Count == 0);
            }
            else
            {
                Require(!after.Aborted && after.FailureRecorded);
                RecoveryMutationSnapshot mutation = after.Mutations.Single(candidate =>
                    string.Equals(
                        candidate.ForwardId,
                        expectedForward,
                        StringComparison.Ordinal));
                Require(mutation.Active && mutation.SelectorPresent);
                Require(mutation.SelectorSha256 is not null &&
                    ContractPatterns.IsSha256(mutation.SelectorSha256));
                Require(!mutation.RollbackAttempted &&
                    !mutation.RollbackAttemptPending);
                Require(after.PendingRollbackOrder.Contains(
                    mutation.InverseId,
                    StringComparer.Ordinal));
            }
            ProductionProofWorkflowAction immediateNext = expectedForward is null
                ? expectedNext
                : ProductionProofWorkflowAction.RecordFailureAbort;
            Require(ProductionProofWorkflowDispatch.Select(after).Action == immediateNext);

            int recordCountAfter = scope.RecordCount;
            ProductionProofExecutionOutcome repeated = executor.ExecuteAsync(
                scope.Facade,
                ProductionProofWorkflowAction.RecordAssetInvariantAbort,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!repeated.Succeeded);
            Require(repeated.Reason == OperatorReason.StateUnavailable);
            Require(repeated.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(scope.RecordCount == recordCountAfter);

            if (expectedForward is not null)
            {
                WorkflowStepResult aborted = driver.AdvanceAsync(
                    scope.Facade,
                    after,
                    CancellationToken.None).GetAwaiter().GetResult();
                Require(!aborted.Succeeded);
                Require(aborted.Reason == OperatorReason.EvidenceGateFailed);
                Require(aborted.Stop == ProductionProofAdvanceStop.FirstFailure);

                RecoverySnapshot afterAbort = scope.Facade.Verify();
                Require(scope.RecordCount == recordCountAfter + 1);
                Require(afterAbort.Aborted && afterAbort.FailureRecorded);
                RecoveryMutationSnapshot preserved = afterAbort.Mutations.Single(candidate =>
                    string.Equals(
                        candidate.ForwardId,
                        expectedForward,
                        StringComparison.Ordinal));
                Require(preserved.Active && preserved.SelectorPresent);
                Require(preserved.SelectorSha256 is not null &&
                    ContractPatterns.IsSha256(preserved.SelectorSha256));
                Require(!preserved.RollbackAttempted &&
                    !preserved.RollbackAttemptPending);
                Require(ProductionProofWorkflowDispatch.Select(afterAbort).Action ==
                    expectedNext);
            }
        }

        static string CanonicalPayloadSha256(JsonElement payload)
        {
            byte[] canonical = StrictJson.Canonicalize(payload);
            try
            {
                return StrictJson.Sha256Hex(canonical);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(canonical);
            }
        }

        static void VerifyUnavailableReadback(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture fixture,
            Func<
                Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope,
                (ProductionReceiptStoreStepExecutor Executor, Action VerifyCalls)>
                createExecutor)
        {
            using Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
                Wvac.ProtectedReceipts.SelfTests
                    .CreateAssetInvariantAbortStoreForOperatorSelfTest(fixture);
            (ProductionReceiptStoreStepExecutor executor, Action verifyCalls) =
                createExecutor(scope);
            ProductionProofWorkflowDriver driver = new(executor);
            RecoverySnapshot before = scope.Facade.Verify();
            Require(ProductionProofWorkflowDispatch.Select(before).Action ==
                ProductionProofWorkflowAction.RecordAssetInvariantAbort);
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = scope.Facade.Verify();

            Require(!result.Succeeded);
            Require(result.Reason == OperatorReason.StateUnavailable);
            Require(result.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(scope.RecordCount == recordCountBefore);
            Require(after.Phase == before.Phase &&
                after.ForwardAllowed == before.ForwardAllowed &&
                after.RestorationRequired == before.RestorationRequired &&
                !after.Aborted && !after.FailureRecorded);
            Require(after.ActiveMutationIds.SequenceEqual(
                before.ActiveMutationIds,
                StringComparer.Ordinal));
            Require(after.Mutations.SequenceEqual(before.Mutations));
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.RecordAssetInvariantAbort);
            verifyCalls();
        }

        FakeCertificateCreationPort beforeMutationPort = new(
            CompleteCertificateCreationObservation());
        VerifyCase(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture
                .BeforeMutation,
            new ProductionReceiptStoreStepExecutor(beforeMutationPort),
            expectedForward: null,
            ProductionProofWorkflowAction.RecordFinalRestoration);
        Require(beforeMutationPort.CreateCallCount == 0 &&
            beforeMutationPort.ReadCallCount == 0);

        FakeCertificateCreationPort certificatePort = new(
            CompleteCertificateCreationObservation());
        VerifyCase(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture.Certificate,
            new ProductionReceiptStoreStepExecutor(certificatePort),
            "create-test-certificate",
            ProductionProofWorkflowAction.RollbackCertificate);
        Require(certificatePort.CreateCallCount == 0 &&
            certificatePort.ReadCallCount == 1);

        FakeCertificateCreationPort signedAssetsPort = new(
            CompleteCertificateCreationObservation());
        VerifyCase(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture.SignedAssets,
            new ProductionReceiptStoreStepExecutor(signedAssetsPort),
            "create-signed-assets",
            ProductionProofWorkflowAction.RollbackCertificate);
        Require(signedAssetsPort.CreateCallCount == 0 &&
            signedAssetsPort.ReadCallCount == 0);

        FakeBitLockerSuspensionPort bitLockerPort = new(
            readback: new BitLockerSuspensionReadback(
                BitLockerSuspensionReadbackState.ProtectionOff,
                new string('b', 64)));
        VerifyCase(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture.BitLocker,
            new ProductionReceiptStoreStepExecutor(bitLockerPort),
            "suspend-bitlocker",
            ProductionProofWorkflowAction.RollbackCertificate);
        Require(bitLockerPort.SuspendCount == 0 &&
            bitLockerPort.ReadbackCount == 1);

        FakeSecurityRestorationPort secureBootPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('c', 64)),
            readbackFactory: phase => new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests
                    .SecurityReadbackForOperatorSelfTest(phase)));
        VerifyCase(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture.SecureBoot,
            new ProductionReceiptStoreStepExecutor(secureBootPort),
            "disable-secure-boot",
            ProductionProofWorkflowAction.RollbackCertificate);
        Require(secureBootPort.ReadbackCount == 1 &&
            secureBootPort.RestoreCount == 0 &&
            secureBootPort.BitLockerRestoreCount == 0 &&
            secureBootPort.TestSigningPrepareCount == 0 &&
            secureBootPort.TestSigningExecuteCount == 0);

        FakeSecurityRestorationPort testSigningPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('d', 64)),
            readbackFactory: phase => new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests
                    .SecurityReadbackForOperatorSelfTest(phase)));
        VerifyCase(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture.TestSigning,
            new ProductionReceiptStoreStepExecutor(testSigningPort),
            "enable-testsigning",
            ProductionProofWorkflowAction.RollbackCertificate);
        Require(testSigningPort.ReadbackCount == 1 &&
            testSigningPort.RestoreCount == 0 &&
            testSigningPort.BitLockerRestoreCount == 0 &&
            testSigningPort.TestSigningPrepareCount == 0 &&
            testSigningPort.TestSigningExecuteCount == 0);

        JsonElement secureBootPendingReadback =
            Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                "secure-boot-off",
                secureBootOverride: true);
        FakeSecurityRestorationPort secureBootPendingPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('e', 64)),
            readback: new SecurityRestorationReadback(
                true,
                secureBootPendingReadback));
        VerifyCase(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture.SecureBoot,
            new ProductionReceiptStoreStepExecutor(secureBootPendingPort),
            "disable-secure-boot",
            ProductionProofWorkflowAction.RollbackCertificate,
            facade => Require(
                facade.ClassifySecureBootDisableReconciliation(
                    secureBootPendingReadback,
                    CanonicalPayloadSha256(secureBootPendingReadback)) ==
                SecureBootDisableReconciliationStatus.PhysicalActionPending));
        Require(secureBootPendingPort.ReadbackCount == 1 &&
            secureBootPendingPort.RestoreCount == 0 &&
            secureBootPendingPort.BitLockerRestoreCount == 0 &&
            secureBootPendingPort.TestSigningPrepareCount == 0 &&
            secureBootPendingPort.TestSigningExecuteCount == 0);

        JsonElement testSigningRebootPendingReadback =
            Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                "testsigning-on",
                bootTimeOverride: "2026-08-22T00:01:00Z",
                testSigningConfiguredWithoutRuntime: true);
        FakeSecurityRestorationPort testSigningRebootPendingPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('f', 64)),
            readback: new SecurityRestorationReadback(
                true,
                testSigningRebootPendingReadback));
        VerifyCase(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture.TestSigning,
            new ProductionReceiptStoreStepExecutor(testSigningRebootPendingPort),
            "enable-testsigning",
            ProductionProofWorkflowAction.RollbackCertificate,
            facade => Require(
                facade.ClassifyTestSigningEnablementReconciliation(
                    testSigningRebootPendingReadback,
                    CanonicalPayloadSha256(testSigningRebootPendingReadback)) ==
                TestSigningEnablementReconciliationStatus.RebootPending));
        Require(testSigningRebootPendingPort.ReadbackCount == 1 &&
            testSigningRebootPendingPort.RestoreCount == 0 &&
            testSigningRebootPendingPort.BitLockerRestoreCount == 0 &&
            testSigningRebootPendingPort.TestSigningPrepareCount == 0 &&
            testSigningRebootPendingPort.TestSigningExecuteCount == 0);

        JsonElement testSigningNotAppliedReadback =
            Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                "testsigning-on",
                bootTimeOverride: "2026-08-22T00:01:00Z",
                testSigningNotApplied: true);
        FakeSecurityRestorationPort testSigningNotAppliedPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('1', 64)),
            readback: new SecurityRestorationReadback(
                true,
                testSigningNotAppliedReadback));
        VerifyCase(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture.TestSigning,
            new ProductionReceiptStoreStepExecutor(testSigningNotAppliedPort),
            "enable-testsigning",
            ProductionProofWorkflowAction.RollbackCertificate,
            facade => Require(
                facade.ClassifyTestSigningEnablementReconciliation(
                    testSigningNotAppliedReadback,
                    CanonicalPayloadSha256(testSigningNotAppliedReadback)) ==
                TestSigningEnablementReconciliationStatus.NotApplied));
        Require(testSigningNotAppliedPort.ReadbackCount == 1 &&
            testSigningNotAppliedPort.RestoreCount == 0 &&
            testSigningNotAppliedPort.BitLockerRestoreCount == 0 &&
            testSigningNotAppliedPort.TestSigningPrepareCount == 0 &&
            testSigningNotAppliedPort.TestSigningExecuteCount == 0);

        VerifyUnavailableReadback(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture.BitLocker,
            _ =>
            {
                FakeBitLockerSuspensionPort port = new(
                    readback: BitLockerSuspensionReadback.Unknown);
                return (
                    new ProductionReceiptStoreStepExecutor(port),
                    () => Require(port.SuspendCount == 0 && port.ReadbackCount == 1));
            });

        VerifyUnavailableReadback(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture.SecureBoot,
            _ =>
            {
                FakeSecurityRestorationPort port = new(
                    new TestSigningRestorationObservation(
                        TestSigningRestorationInvocation.Succeeded,
                        0,
                        new string('2', 64)),
                    readback: SecurityRestorationReadback.Unknown);
                return (
                    new ProductionReceiptStoreStepExecutor(port),
                    () => Require(port.ReadbackCount == 1 &&
                        port.RestoreCount == 0 &&
                        port.BitLockerRestoreCount == 0 &&
                        port.TestSigningPrepareCount == 0 &&
                        port.TestSigningExecuteCount == 0));
            });

        VerifyUnavailableReadback(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture.SecureBoot,
            scope =>
            {
                FakeSecurityRestorationPort port = new(
                    new TestSigningRestorationObservation(
                        TestSigningRestorationInvocation.Succeeded,
                        0,
                        new string('3', 64)),
                    readback: new SecurityRestorationReadback(
                        true,
                        Wvac.ProtectedReceipts.SelfTests
                            .SecurityReadbackForOperatorSelfTest(
                                "secure-boot-off",
                                manifest: scope.Facade.ReadManifest(),
                                bitLockerVolumeIdentitySha256: new string('0', 64))));
                return (
                    new ProductionReceiptStoreStepExecutor(port),
                    () => Require(port.ReadbackCount == 1 &&
                        port.RestoreCount == 0 &&
                        port.BitLockerRestoreCount == 0 &&
                        port.TestSigningPrepareCount == 0 &&
                        port.TestSigningExecuteCount == 0));
            });

        VerifyUnavailableReadback(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture.TestSigning,
            _ =>
            {
                FakeSecurityRestorationPort port = new(
                    new TestSigningRestorationObservation(
                        TestSigningRestorationInvocation.Succeeded,
                        0,
                        new string('4', 64)),
                    readback: SecurityRestorationReadback.Unknown);
                return (
                    new ProductionReceiptStoreStepExecutor(port),
                    () => Require(port.ReadbackCount == 1 &&
                        port.RestoreCount == 0 &&
                        port.BitLockerRestoreCount == 0 &&
                        port.TestSigningPrepareCount == 0 &&
                        port.TestSigningExecuteCount == 0));
            });

        VerifyUnavailableReadback(
            Wvac.ProtectedReceipts.SelfTests.OperatorAssetInvariantAbortFixture.TestSigning,
            scope =>
            {
                FakeSecurityRestorationPort port = new(
                    new TestSigningRestorationObservation(
                        TestSigningRestorationInvocation.Succeeded,
                        0,
                        new string('5', 64)),
                    readback: new SecurityRestorationReadback(
                        true,
                        Wvac.ProtectedReceipts.SelfTests
                            .SecurityReadbackForOperatorSelfTest(
                                "testsigning-on",
                                manifest: scope.Facade.ReadManifest(),
                                bitLockerVolumeIdentitySha256: new string('0', 64))));
                return (
                    new ProductionReceiptStoreStepExecutor(port),
                    () => Require(port.ReadbackCount == 1 &&
                        port.RestoreCount == 0 &&
                        port.BitLockerRestoreCount == 0 &&
                        port.TestSigningPrepareCount == 0 &&
                        port.TestSigningExecuteCount == 0));
            });

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests
                   .CreateAssetInvariantAbortStoreForOperatorSelfTest(
                       Wvac.ProtectedReceipts.SelfTests
                           .OperatorAssetInvariantAbortFixture.Certificate))
        {
            FakeCertificateCreationPort unknownPort = new(
                UnknownCertificateCreationObservation());
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(unknownPort));
            RecoverySnapshot before = scope.Facade.Verify();
            int recordCountBefore = scope.RecordCount;
            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = scope.Facade.Verify();
            Require(!result.Succeeded);
            Require(result.Reason == OperatorReason.StateUnavailable);
            Require(result.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);
            Require(scope.RecordCount == recordCountBefore);
            Require(after.Phase == before.Phase &&
                !after.Aborted && !after.FailureRecorded);
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.RecordAssetInvariantAbort);
            Require(unknownPort.CreateCallCount == 0 && unknownPort.ReadCallCount == 1);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests
                   .CreateAssetInvariantAbortStoreForOperatorSelfTest(
                       Wvac.ProtectedReceipts.SelfTests
                           .OperatorAssetInvariantAbortFixture.Certificate))
        {
            FakeCertificateCreationPort committedPort = new(
                CompleteCertificateCreationObservation());
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor(committedPort));
            RecoverySnapshot before = scope.Facade.Verify();
            scope.Store.CrashPoint = AtomicWriteCrashPoint.AfterCommitAtomicRename;
            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            RecoverySnapshot after = scope.Facade.Verify();
            Require(!result.Succeeded);
            Require(result.Reason == OperatorReason.EvidenceGateFailed);
            Require(result.Stop == ProductionProofAdvanceStop.FirstFailure);
            Require(!after.Aborted && after.FailureRecorded);
            RecoveryMutationSnapshot mutation = after.Mutations.Single(candidate =>
                string.Equals(
                    candidate.ForwardId,
                    "create-test-certificate",
                    StringComparison.Ordinal));
            Require(mutation.Active && mutation.SelectorPresent);
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.RecordFailureAbort);
            Require(committedPort.CreateCallCount == 0 &&
                committedPort.ReadCallCount == 1);

            WorkflowStepResult aborted = driver.AdvanceAsync(
                scope.Facade,
                after,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!aborted.Succeeded);
            Require(aborted.Reason == OperatorReason.EvidenceGateFailed);
            Require(aborted.Stop == ProductionProofAdvanceStop.FirstFailure);
            RecoverySnapshot replayed = scope.Facade.Verify();
            Require(replayed.Aborted && replayed.FailureRecorded);
            Require(ProductionProofWorkflowDispatch.Select(replayed).Action ==
                ProductionProofWorkflowAction.RollbackCertificate);
        }
    }

    private static void ProductionOrdinaryRollbackAmbiguityDriverIntegrationTests()
    {
        (
            Wvac.ProtectedReceipts.SelfTests.OperatorOrdinaryRollbackAmbiguityFixture Fixture,
            ProductionProofWorkflowAction ReconcileAction,
            ProductionProofWorkflowAction NextAction,
            string Forward,
            string Inverse,
            bool CommitBeforeThrow)[] cases =
        [
            (
                Wvac.ProtectedReceipts.SelfTests
                    .OperatorOrdinaryRollbackAmbiguityFixture.RootDevice,
                ProductionProofWorkflowAction.ReconcilePendingRootDeviceRollback,
                ProductionProofWorkflowAction.RollbackDriverPackage,
                "create-root-device",
                "remove-root-device",
                false),
            (
                Wvac.ProtectedReceipts.SelfTests
                    .OperatorOrdinaryRollbackAmbiguityFixture.DriverPackage,
                ProductionProofWorkflowAction.ReconcilePendingDriverPackageRollback,
                ProductionProofWorkflowAction.RollbackCertificate,
                "install-driver-package",
                "delete-driver-package",
                false),
            (
                Wvac.ProtectedReceipts.SelfTests
                    .OperatorOrdinaryRollbackAmbiguityFixture.Certificate,
                ProductionProofWorkflowAction.ReconcilePendingCertificateRollback,
                ProductionProofWorkflowAction.RollbackSignedAssets,
                "create-test-certificate",
                "remove-test-certificate",
                true),
        ];

        foreach (var testCase in cases)
        {
            using Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
                Wvac.ProtectedReceipts.SelfTests
                    .CreateOrdinaryRollbackAmbiguityStoreForOperatorSelfTest(
                        testCase.Fixture);
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor());
            RecoverySnapshot before = scope.Facade.Verify();
            Require(ProductionProofWorkflowDispatch.Select(before).Action ==
                testCase.ReconcileAction);
            Require(before.PendingRollbackAttempts.SequenceEqual(
                [testCase.Inverse],
                StringComparer.Ordinal));
            int recordCountBefore = scope.RecordCount;
            if (testCase.CommitBeforeThrow)
            {
                scope.Store.CrashPoint = AtomicWriteCrashPoint.AfterAtomicRename;
            }

            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!result.Succeeded);
            Require(result.Reason == OperatorReason.EvidenceGateFailed);
            Require(result.Stop == ProductionProofAdvanceStop.FirstFailure);

            RecoverySnapshot after = scope.Facade.Verify();
            RecoveryMutationSnapshot mutation = after.Mutations.Single(item =>
                string.Equals(item.ForwardId, testCase.Forward, StringComparison.Ordinal));
            Require(after.Aborted);
            Require(after.FailureRecorded);
            Require(after.PendingRollbackAttempts.Count == 0);
            Require(after.ActiveMutationIds.Contains(
                testCase.Forward,
                StringComparer.Ordinal));
            Require(mutation.RollbackAttempted);
            Require(!mutation.RollbackAttemptPending);
            Require(scope.RecordCount == recordCountBefore + 1);
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                testCase.NextAction);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorJournalAbortStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests
                   .CreateOrdinaryRollbackAmbiguityStoreForOperatorSelfTest(
                       Wvac.ProtectedReceipts.SelfTests
                           .OperatorOrdinaryRollbackAmbiguityFixture.RootDevice))
        {
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor());
            RecoverySnapshot before = scope.Facade.Verify();
            int recordCountBefore = scope.RecordCount;
            scope.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate;

            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!result.Succeeded);
            Require(result.Reason == OperatorReason.StateUnavailable);
            Require(result.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry);

            RecoverySnapshot after = scope.Facade.Verify();
            Require(scope.RecordCount == recordCountBefore);
            Require(after.RunId == before.RunId);
            Require(after.Phase == before.Phase);
            Require(after.Aborted == before.Aborted);
            Require(after.FailureRecorded == before.FailureRecorded);
            Require(after.PendingRollbackAttempts.SequenceEqual(
                before.PendingRollbackAttempts,
                StringComparer.Ordinal));
            Require(after.ActiveMutationIds.SequenceEqual(
                before.ActiveMutationIds,
                StringComparer.Ordinal));
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.ReconcilePendingRootDeviceRollback);
        }
    }

    private static void ProductionSignedAssetsRollbackDriverIntegrationTests()
    {
        using (Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests
                   .CreateSignedAssetsRollbackStoreForOperatorSelfTest(
                       Wvac.ProtectedReceipts.SelfTests
                           .OperatorSignedAssetsRollbackFixture.Ready))
        {
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor());
            RecoverySnapshot before = scope.Facade.Verify();
            Require(ProductionProofWorkflowDispatch.Select(before).Action ==
                ProductionProofWorkflowAction.RollbackSignedAssets);
            Require(before.SignedPackageAssetState == "present");
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(result.Succeeded);
            Require(result.Reason == OperatorReason.Ok);
            Require(result.Stop == ProductionProofAdvanceStop.StepBoundary);

            RecoverySnapshot after = scope.Facade.Verify();
            Require(after.SignedPackageAssetState == "absent");
            Require(!after.ActiveMutationIds.Contains(
                "create-signed-assets",
                StringComparer.Ordinal));
            Require(after.PendingRollbackAttempts.Count == 0);
            // attempt + result only; the authenticated post-delete readback is
            // read-only and must not create an implicit recovery record.
            Require(scope.RecordCount == recordCountBefore + 2);
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.RecordFinalRestoration);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests
                   .CreateSignedAssetsRollbackStoreForOperatorSelfTest(
                       Wvac.ProtectedReceipts.SelfTests
                           .OperatorSignedAssetsRollbackFixture.PartialDeleteFailure))
        {
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor());
            RecoverySnapshot before = scope.Facade.Verify();
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult interrupted = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!interrupted.Succeeded);
            Require(interrupted.Reason == OperatorReason.StateUnavailable);
            Require(interrupted.Stop == ProductionProofAdvanceStop.FirstFailure);

            RecoverySnapshot pending = scope.Facade.Verify();
            Require(pending.SignedPackageAssetState == "delete-pending");
            Require(pending.PendingRollbackAttempts.SequenceEqual(
                ["remove-signed-assets"],
                StringComparer.Ordinal));
            Require(pending.ActiveMutationIds.Contains(
                "create-signed-assets",
                StringComparer.Ordinal));
            Require(scope.RecordCount == recordCountBefore + 1);
            Require(ProductionProofWorkflowDispatch.Select(pending).Action ==
                ProductionProofWorkflowAction.ReconcilePendingSignedAssetsRollback);

            WorkflowStepResult reconciled = driver.AdvanceAsync(
                scope.Facade,
                pending,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!reconciled.Succeeded);
            Require(reconciled.Reason == OperatorReason.EvidenceGateFailed);
            Require(reconciled.Stop == ProductionProofAdvanceStop.FirstFailure);

            RecoverySnapshot stopped = scope.Facade.Verify();
            // The tombstone is deliberately still present: reconciliation did
            // not call DeleteSignedPackage a second time.
            Require(stopped.SignedPackageAssetState == "delete-pending");
            Require(stopped.FailureRecorded);
            Require(stopped.PendingRollbackAttempts.Count == 0);
            Require(stopped.ActiveMutationIds.Contains(
                "create-signed-assets",
                StringComparer.Ordinal));
            Require(scope.RecordCount == recordCountBefore + 2);
            Require(ProductionProofWorkflowDispatch.Select(stopped).Action ==
                ProductionProofWorkflowAction.FailClosed);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests
                   .CreateSignedAssetsRollbackStoreForOperatorSelfTest(
                       Wvac.ProtectedReceipts.SelfTests
                           .OperatorSignedAssetsRollbackFixture.ResultCommitAfterRename))
        {
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor());
            RecoverySnapshot before = scope.Facade.Verify();
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(result.Succeeded);
            Require(result.Reason == OperatorReason.Ok);
            Require(result.Stop == ProductionProofAdvanceStop.StepBoundary);

            RecoverySnapshot after = scope.Facade.Verify();
            Require(after.SignedPackageAssetState == "absent");
            Require(after.PendingRollbackAttempts.Count == 0);
            Require(!after.ActiveMutationIds.Contains(
                "create-signed-assets",
                StringComparer.Ordinal));
            // rollback-result was durable before the injected throw, so the
            // executor accepts the fresh exact replay without another delete.
            Require(scope.RecordCount == recordCountBefore + 2);
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.RecordFinalRestoration);
        }

        using (Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests
                   .CreateSignedAssetsRollbackStoreForOperatorSelfTest(
                       Wvac.ProtectedReceipts.SelfTests
                           .OperatorSignedAssetsRollbackFixture.PendingAttemptAfterDelete))
        {
            ProductionProofWorkflowDriver driver = new(
                new ProductionReceiptStoreStepExecutor());
            RecoverySnapshot before = scope.Facade.Verify();
            Require(ProductionProofWorkflowDispatch.Select(before).Action ==
                ProductionProofWorkflowAction.ReconcilePendingSignedAssetsRollback);
            Require(before.SignedPackageAssetState == "absent");
            Require(before.PendingRollbackAttempts.SequenceEqual(
                ["remove-signed-assets"],
                StringComparer.Ordinal));
            int recordCountBefore = scope.RecordCount;

            WorkflowStepResult result = driver.AdvanceAsync(
                scope.Facade,
                before,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!result.Succeeded);
            Require(result.Reason == OperatorReason.EvidenceGateFailed);
            Require(result.Stop == ProductionProofAdvanceStop.FirstFailure);

            RecoverySnapshot after = scope.Facade.Verify();
            Require(after.SignedPackageAssetState == "absent");
            Require(after.FailureRecorded);
            Require(after.PendingRollbackAttempts.Count == 0);
            Require(after.ActiveMutationIds.Contains(
                "create-signed-assets",
                StringComparer.Ordinal));
            Require(scope.RecordCount == recordCountBefore + 1);
            Require(ProductionProofWorkflowDispatch.Select(after).Action ==
                ProductionProofWorkflowAction.FailClosed);
        }
    }

    private static void ProductionSecurityRestorationDriverIntegrationTests()
    {
        using Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope scope =
            Wvac.ProtectedReceipts.SelfTests
                .CreateSecurityRestorationStoreForOperatorSelfTest();
        ProductionProofWorkflowDriver driver = new(
            new ProductionReceiptStoreStepExecutor(
                new FakeSecurityRestorationPort(
                    new TestSigningRestorationObservation(
                        TestSigningRestorationInvocation.Succeeded,
                        0,
                        new string('a', 64)))));

        RecoverySnapshot beforeAssets = scope.Facade.Verify();
        Require(ProductionProofWorkflowDispatch.Select(beforeAssets).Action ==
            ProductionProofWorkflowAction.RollbackSignedAssets);
        WorkflowStepResult assets = driver.AdvanceAsync(
            scope.Facade,
            beforeAssets,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(assets.Succeeded);

        RecoverySnapshot beforeSecurity = scope.Facade.Verify();
        Require(ProductionProofWorkflowDispatch.Select(beforeSecurity).Action ==
            ProductionProofWorkflowAction.RollbackTestSigningAndSecureBoot);
        int recordCountBefore = scope.RecordCount;
        WorkflowStepResult result = driver.AdvanceAsync(
            scope.Facade,
            beforeSecurity,
            CancellationToken.None).GetAwaiter().GetResult();

        Require(result.Succeeded);
        Require(result.Reason == OperatorReason.Ok);
        Require(result.Stop == ProductionProofAdvanceStop.PhysicalActionRequired);
        RecoverySnapshot after = scope.Facade.Verify();
        Require(after.RequiredSecurityReadbacks.SequenceEqual(
            ["testsigning-restored"],
            StringComparer.Ordinal));
        Require(after.PendingRollbackAttempts.SequenceEqual(
            ["enable-secure-boot"],
            StringComparer.Ordinal));
        Require(scope.RecordCount == recordCountBefore + 3);

        using Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope
            ambiguousScope = Wvac.ProtectedReceipts.SelfTests
                .CreateSecurityRestorationStoreForOperatorSelfTest();
        FakeSecurityRestorationPort ambiguousPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.OutcomeUnknown,
                null,
                new string('b', 64)));
        ProductionProofWorkflowDriver ambiguousDriver = new(
            new ProductionReceiptStoreStepExecutor(ambiguousPort));
        Require(ambiguousDriver.AdvanceAsync(
            ambiguousScope.Facade,
            ambiguousScope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult().Succeeded);
        WorkflowStepResult ambiguousResult = ambiguousDriver.AdvanceAsync(
            ambiguousScope.Facade,
            ambiguousScope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!ambiguousResult.Succeeded);
        Require(ambiguousResult.Stop == ProductionProofAdvanceStop.FirstFailure);
        RecoverySnapshot ambiguousAfter = ambiguousScope.Facade.Verify();
        Require(ambiguousPort.RestoreCount == 1);
        Require(ambiguousAfter.FailureRecorded);
        Require(ambiguousAfter.PendingRollbackAttempts.SequenceEqual(
            ["enable-secure-boot"],
            StringComparer.Ordinal));
        Require(ProductionProofWorkflowDispatch.Select(ambiguousAfter).Action ==
            ProductionProofWorkflowAction.ReconcilePendingSecureBootRollback);

        using Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope
            attemptCrashScope = Wvac.ProtectedReceipts.SelfTests
                .CreateSecurityRestorationStoreForOperatorSelfTest();
        FakeSecurityRestorationPort attemptCrashPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('c', 64)));
        ProductionProofWorkflowDriver attemptCrashDriver = new(
            new ProductionReceiptStoreStepExecutor(attemptCrashPort));
        Require(attemptCrashDriver.AdvanceAsync(
            attemptCrashScope.Facade,
            attemptCrashScope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult().Succeeded);
        int crashRecordCount = attemptCrashScope.RecordCount;
        attemptCrashScope.Store.CrashPoint = AtomicWriteCrashPoint.AfterAtomicRename;
        WorkflowStepResult attemptCrash = attemptCrashDriver.AdvanceAsync(
            attemptCrashScope.Facade,
            attemptCrashScope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!attemptCrash.Succeeded);
        Require(attemptCrashPort.RestoreCount == 0);
        Require(attemptCrashScope.RecordCount == crashRecordCount + 1);
        Require(attemptCrashScope.Facade.Verify().PendingRollbackAttempts
            .SequenceEqual(["restore-testsigning"], StringComparer.Ordinal));

        using Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope
            preRebootScope = Wvac.ProtectedReceipts.SelfTests
                .CreateSecurityRestorationStoreForOperatorSelfTest();
        SecurityRestorationReadback preRebootReadback = new(
            true,
            Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                "testsigning-restored",
                pass: true,
                bootTimeOverride: "2026-08-22T00:02:00Z"));
        FakeSecurityRestorationPort preRebootPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('d', 64)),
            preRebootReadback);
        ProductionProofWorkflowDriver preRebootDriver = new(
            new ProductionReceiptStoreStepExecutor(preRebootPort));
        Require(preRebootDriver.AdvanceAsync(
            preRebootScope.Facade,
            preRebootScope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult().Succeeded);
        Require(preRebootDriver.AdvanceAsync(
            preRebootScope.Facade,
            preRebootScope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult().Succeeded);
        RecoverySnapshot preRebootBefore = preRebootScope.Facade.Verify();
        int preRebootRecordCount = preRebootScope.RecordCount;
        WorkflowStepResult preReboot = preRebootDriver.AdvanceAsync(
            preRebootScope.Facade,
            preRebootBefore,
            CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot preRebootAfter = preRebootScope.Facade.Verify();
        Require(preReboot.Succeeded);
        Require(preReboot.Stop == ProductionProofAdvanceStop.RebootRequired);
        Require(preRebootPort.ReadbackCount == 1);
        Require(preRebootScope.RecordCount == preRebootRecordCount);
        Require(!preRebootAfter.FailureRecorded);
        Require(preRebootAfter.RequiredSecurityReadbacks.SequenceEqual(
            preRebootBefore.RequiredSecurityReadbacks,
            StringComparer.Ordinal));

        using Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope
            bitLockerScope = Wvac.ProtectedReceipts.SelfTests
                .CreateSecurityRestorationStoreForOperatorSelfTest();
        FakeSecurityRestorationPort bitLockerPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('e', 64)),
            readbackFactory: phase => new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    phase,
                    pass: true,
                    bootTimeOverride: "2026-08-22T00:03:00Z")));
        FakeFinalRestorationPort bitLockerFinalPort = new(
            new FinalRestorationEvidence(
                true,
                Wvac.ProtectedReceipts.SelfTests
                    .FinalRestorationPayloadForOperatorSelfTest(
                        bitLockerScope.Facade.ReadManifest())));
        ProductionReceiptStoreStepExecutor bitLockerExecutor = new(
            bitLockerPort,
            bitLockerFinalPort);
        ProductionProofWorkflowDriver bitLockerDriver = new(bitLockerExecutor);
        Require(bitLockerDriver.AdvanceAsync(
            bitLockerScope.Facade,
            bitLockerScope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult().Succeeded);
        Require(bitLockerDriver.AdvanceAsync(
            bitLockerScope.Facade,
            bitLockerScope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult().Succeeded);
        Require(bitLockerDriver.AdvanceAsync(
            bitLockerScope.Facade,
            bitLockerScope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult().Succeeded);
        Require(bitLockerDriver.AdvanceAsync(
            bitLockerScope.Facade,
            bitLockerScope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult().Succeeded);
        RecoverySnapshot beforeBitLocker = bitLockerScope.Facade.Verify();
        Require(ProductionProofWorkflowDispatch.Select(beforeBitLocker).Action ==
            ProductionProofWorkflowAction.RollbackBitLocker);
        WorkflowStepResult bitLockerResult = bitLockerDriver.AdvanceAsync(
            bitLockerScope.Facade,
            beforeBitLocker,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(bitLockerResult.Succeeded);
        Require(bitLockerResult.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(bitLockerPort.BitLockerRestoreCount == 1);
        RecoverySnapshot bitLockerResultState = bitLockerScope.Facade.Verify();
        Require(bitLockerResultState.RequiredSecurityReadbacks.SequenceEqual(
            ["bitlocker-on"], StringComparer.Ordinal));
        WorkflowStepResult bitLockerReadbackResult = bitLockerDriver.AdvanceAsync(
            bitLockerScope.Facade,
            bitLockerResultState,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(bitLockerReadbackResult.Succeeded);
        Require(bitLockerReadbackResult.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(!bitLockerScope.Facade.Verify().ActiveMutationIds.Contains(
            "suspend-bitlocker", StringComparer.Ordinal));
        RecoverySnapshot beforeFinalRestoration = bitLockerScope.Facade.Verify();
        Require(ProductionProofWorkflowDispatch.Select(beforeFinalRestoration).Action ==
            ProductionProofWorkflowAction.RecordFinalRestoration);
        int beforeWrongActionSealRecordCount = bitLockerScope.RecordCount;
        ProductionProofExecutionOutcome wrongActionSeal = bitLockerExecutor.ExecuteAsync(
            bitLockerScope.Facade,
            ProductionProofWorkflowAction.Seal,
            CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot afterWrongActionSeal = bitLockerScope.Facade.Verify();
        Require(!wrongActionSeal.Succeeded);
        Require(wrongActionSeal.Reason == OperatorReason.StateUnavailable);
        Require(wrongActionSeal.Stop ==
            ProductionProofAdvanceStop.AppendFailureNoRetry);
        Require(bitLockerScope.RecordCount == beforeWrongActionSealRecordCount);
        Require(!afterWrongActionSeal.Sealed);
        Require(ProductionProofWorkflowDispatch.Select(afterWrongActionSeal).Action ==
            ProductionProofWorkflowAction.RecordFinalRestoration);
        int beforeFinalRestorationRecordCount = bitLockerScope.RecordCount;
        WorkflowStepResult finalRestorationResult = bitLockerDriver.AdvanceAsync(
            bitLockerScope.Facade,
            beforeFinalRestoration,
            CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot afterFinalRestoration = bitLockerScope.Facade.Verify();
        Require(finalRestorationResult.Succeeded);
        Require(finalRestorationResult.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(afterFinalRestoration.FinalRestorationRecorded);
        Require(bitLockerScope.RecordCount == beforeFinalRestorationRecordCount + 1);
        Require(bitLockerFinalPort.CallCount == 1);
        Require(ProductionProofWorkflowDispatch.Select(afterFinalRestoration).Action ==
            ProductionProofWorkflowAction.Seal);
        int beforeSealRecordCount = bitLockerScope.RecordCount;
        WorkflowStepResult sealResult = bitLockerDriver.AdvanceAsync(
            bitLockerScope.Facade,
            afterFinalRestoration,
            CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot afterSeal = bitLockerScope.Facade.Verify();
        Require(sealResult.Succeeded);
        Require(sealResult.Reason == OperatorReason.Ok);
        Require(sealResult.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(afterSeal.Sealed);
        Require(!afterSeal.SealPassed);
        Require(bitLockerScope.RecordCount == beforeSealRecordCount + 1);
        Require(ProductionProofWorkflowDispatch.Select(afterSeal).Action ==
            ProductionProofWorkflowAction.End);

        using Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope
            finalCommitScope = Wvac.ProtectedReceipts.SelfTests
                .CreateSecurityRestorationStoreForOperatorSelfTest();
        FakeSecurityRestorationPort finalCommitSecurityPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('6', 64)),
            readbackFactory: phase => new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    phase,
                    pass: true,
                    bootTimeOverride: "2026-08-22T00:03:00Z")));
        FakeFinalRestorationPort finalCommitPort = new(
            new FinalRestorationEvidence(
                true,
                Wvac.ProtectedReceipts.SelfTests
                    .FinalRestorationPayloadForOperatorSelfTest(
                        finalCommitScope.Facade.ReadManifest())));
        ProductionProofWorkflowDriver finalCommitDriver = new(
            new ProductionReceiptStoreStepExecutor(
                finalCommitSecurityPort,
                finalCommitPort));
        AdvanceSecurityRestorationToFinal(finalCommitScope, finalCommitDriver);
        RecoverySnapshot finalCommitBefore = finalCommitScope.Facade.Verify();
        int finalCommitCount = finalCommitScope.RecordCount;
        finalCommitScope.Store.CrashPoint = AtomicWriteCrashPoint.AfterAtomicRename;
        WorkflowStepResult finalCommit = finalCommitDriver.AdvanceAsync(
            finalCommitScope.Facade,
            finalCommitBefore,
            CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot finalCommitAfter = finalCommitScope.Facade.Verify();
        Require(finalCommit.Succeeded);
        Require(finalCommitAfter.FinalRestorationRecorded);
        Require(finalCommitScope.RecordCount == finalCommitCount + 1);
        Require(finalCommitPort.CallCount == 1);
        Require(ProductionProofWorkflowDispatch.Select(finalCommitAfter).Action ==
            ProductionProofWorkflowAction.Seal);
        int sealCommitCount = finalCommitScope.RecordCount;
        finalCommitScope.Store.CrashPoint = AtomicWriteCrashPoint.AfterAtomicRename;
        WorkflowStepResult sealCommit = finalCommitDriver.AdvanceAsync(
            finalCommitScope.Facade,
            finalCommitAfter,
            CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot sealCommitAfter = finalCommitScope.Facade.Verify();
        Require(sealCommit.Succeeded);
        Require(sealCommit.Reason == OperatorReason.Ok);
        Require(sealCommit.Stop == ProductionProofAdvanceStop.StepBoundary);
        Require(sealCommitAfter.Sealed);
        Require(!sealCommitAfter.SealPassed);
        Require(finalCommitScope.RecordCount == sealCommitCount + 1);
        Require(ProductionProofWorkflowDispatch.Select(sealCommitAfter).Action ==
            ProductionProofWorkflowAction.End);

        using Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope
            finalRetryScope = Wvac.ProtectedReceipts.SelfTests
                .CreateSecurityRestorationStoreForOperatorSelfTest();
        FakeSecurityRestorationPort finalRetrySecurityPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('7', 64)),
            readbackFactory: phase => new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    phase,
                    pass: true,
                    bootTimeOverride: "2026-08-22T00:03:00Z")));
        FakeFinalRestorationPort unavailableFinalPort = new(
            FinalRestorationEvidence.Unknown);
        ProductionProofWorkflowDriver unavailableFinalDriver = new(
            new ProductionReceiptStoreStepExecutor(
                finalRetrySecurityPort,
                unavailableFinalPort));
        AdvanceSecurityRestorationToFinal(finalRetryScope, unavailableFinalDriver);
        RecoverySnapshot finalRetryBefore = finalRetryScope.Facade.Verify();
        int finalRetryCount = finalRetryScope.RecordCount;
        WorkflowStepResult unavailableFinal = unavailableFinalDriver.AdvanceAsync(
            finalRetryScope.Facade,
            finalRetryBefore,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!unavailableFinal.Succeeded);
        Require(unavailableFinal.Stop ==
            ProductionProofAdvanceStop.AppendFailureNoRetry);
        Require(unavailableFinalPort.CallCount == 1);
        Require(finalRetryScope.RecordCount == finalRetryCount);
        Require(!finalRetryScope.Facade.Verify().FinalRestorationRecorded);
        FakeFinalRestorationPort recoveredFinalPort = new(
            new FinalRestorationEvidence(
                true,
                Wvac.ProtectedReceipts.SelfTests
                    .FinalRestorationPayloadForOperatorSelfTest(
                        finalRetryScope.Facade.ReadManifest())));
        ProductionProofWorkflowDriver recoveredFinalDriver = new(
            new ProductionReceiptStoreStepExecutor(
                finalRetrySecurityPort,
                recoveredFinalPort));
        WorkflowStepResult recoveredFinal = recoveredFinalDriver.AdvanceAsync(
            finalRetryScope.Facade,
            finalRetryScope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(recoveredFinal.Succeeded);
        Require(recoveredFinalPort.CallCount == 1);
        Require(finalRetryScope.Facade.Verify().FinalRestorationRecorded);
        RecoverySnapshot beforeSealWriteFailure = finalRetryScope.Facade.Verify();
        Require(ProductionProofWorkflowDispatch.Select(beforeSealWriteFailure).Action ==
            ProductionProofWorkflowAction.Seal);
        int beforeSealWriteFailureRecordCount = finalRetryScope.RecordCount;
        finalRetryScope.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate;
        WorkflowStepResult sealWriteFailure = recoveredFinalDriver.AdvanceAsync(
            finalRetryScope.Facade,
            beforeSealWriteFailure,
            CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot afterSealWriteFailure = finalRetryScope.Facade.Verify();
        Require(!sealWriteFailure.Succeeded);
        Require(sealWriteFailure.Reason == OperatorReason.StateUnavailable);
        Require(sealWriteFailure.Stop ==
            ProductionProofAdvanceStop.AppendFailureNoRetry);
        Require(finalRetryScope.RecordCount == beforeSealWriteFailureRecordCount);
        Require(!afterSealWriteFailure.Sealed);
        Require(ProductionProofWorkflowDispatch.Select(afterSealWriteFailure).Action ==
            ProductionProofWorkflowAction.Seal);

        using Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope
            bitLockerAttemptCrashScope = Wvac.ProtectedReceipts.SelfTests
                .CreateSecurityRestorationStoreForOperatorSelfTest();
        FakeSecurityRestorationPort bitLockerAttemptCrashPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('1', 64)),
            readbackFactory: phase => new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    phase,
                    pass: true,
                    bootTimeOverride: "2026-08-22T00:03:00Z")));
        ProductionProofWorkflowDriver bitLockerAttemptCrashDriver = new(
            new ProductionReceiptStoreStepExecutor(bitLockerAttemptCrashPort));
        for (int index = 0; index < 4; index++)
        {
            Require(bitLockerAttemptCrashDriver.AdvanceAsync(
                bitLockerAttemptCrashScope.Facade,
                bitLockerAttemptCrashScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult().Succeeded);
        }
        int bitLockerAttemptCrashCount = bitLockerAttemptCrashScope.RecordCount;
        bitLockerAttemptCrashScope.Store.CrashPoint =
            AtomicWriteCrashPoint.AfterAtomicRename;
        WorkflowStepResult bitLockerAttemptCrash =
            bitLockerAttemptCrashDriver.AdvanceAsync(
                bitLockerAttemptCrashScope.Facade,
                bitLockerAttemptCrashScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        Require(!bitLockerAttemptCrash.Succeeded);
        Require(bitLockerAttemptCrashPort.BitLockerRestoreCount == 0);
        Require(bitLockerAttemptCrashScope.RecordCount == bitLockerAttemptCrashCount + 1);
        Require(bitLockerAttemptCrashScope.Facade.Verify().PendingRollbackAttempts
            .SequenceEqual(["resume-bitlocker"], StringComparer.Ordinal));
        FakeSecurityRestorationPort bitLockerAttemptFreshPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('5', 64)),
            readbackFactory: phase => new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    phase,
                    pass: false,
                    bootTimeOverride: "2026-08-22T00:03:00Z")));
        ProductionProofWorkflowDriver bitLockerAttemptFreshDriver = new(
            new ProductionReceiptStoreStepExecutor(bitLockerAttemptFreshPort));
        WorkflowStepResult bitLockerAttemptFresh =
            bitLockerAttemptFreshDriver.AdvanceAsync(
                bitLockerAttemptCrashScope.Facade,
                bitLockerAttemptCrashScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot bitLockerAttemptFreshState =
            bitLockerAttemptCrashScope.Facade.Verify();
        Require(!bitLockerAttemptFresh.Succeeded);
        Require(bitLockerAttemptFreshPort.BitLockerRestoreCount == 0);
        Require(bitLockerAttemptFreshState.FailureRecorded);
        Require(!bitLockerAttemptFreshState.PendingRollbackAttempts.Contains(
            "resume-bitlocker", StringComparer.Ordinal));

        using Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope
            bitLockerUnknownScope = Wvac.ProtectedReceipts.SelfTests
                .CreateSecurityRestorationStoreForOperatorSelfTest();
        FakeSecurityRestorationPort bitLockerUnknownPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('2', 64)),
            readbackFactory: phase => new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    phase,
                    pass: true,
                    bootTimeOverride: "2026-08-22T00:03:00Z")),
            bitLockerRestoration: new BitLockerRestorationObservation(
                BitLockerRestorationInvocation.OutcomeUnknown,
                null,
                new string('3', 64)));
        ProductionProofWorkflowDriver bitLockerUnknownDriver = new(
            new ProductionReceiptStoreStepExecutor(bitLockerUnknownPort));
        for (int index = 0; index < 4; index++)
        {
            Require(bitLockerUnknownDriver.AdvanceAsync(
                bitLockerUnknownScope.Facade,
                bitLockerUnknownScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult().Succeeded);
        }
        WorkflowStepResult bitLockerUnknown = bitLockerUnknownDriver.AdvanceAsync(
            bitLockerUnknownScope.Facade,
            bitLockerUnknownScope.Facade.Verify(),
            CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot bitLockerUnknownState = bitLockerUnknownScope.Facade.Verify();
        Require(!bitLockerUnknown.Succeeded);
        Require(bitLockerUnknownPort.BitLockerRestoreCount == 1);
        Require(bitLockerUnknownState.FailureRecorded);
        Require(!bitLockerUnknownState.PendingRollbackAttempts.Contains(
            "resume-bitlocker", StringComparer.Ordinal));

        using Wvac.ProtectedReceipts.SelfTests.OperatorSignedAssetsRollbackStoreScope
            bitLockerNotReadyScope = Wvac.ProtectedReceipts.SelfTests
                .CreateSecurityRestorationStoreForOperatorSelfTest();
        FakeSecurityRestorationPort bitLockerNotReadyPort = new(
            new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.Succeeded,
                0,
                new string('4', 64)),
            readbackFactory: phase => new SecurityRestorationReadback(
                true,
                Wvac.ProtectedReceipts.SelfTests.SecurityReadbackForOperatorSelfTest(
                    phase,
                    pass: phase != "bitlocker-on",
                    bootTimeOverride: "2026-08-22T00:03:00Z")));
        ProductionProofWorkflowDriver bitLockerNotReadyDriver = new(
            new ProductionReceiptStoreStepExecutor(bitLockerNotReadyPort));
        for (int index = 0; index < 5; index++)
        {
            Require(bitLockerNotReadyDriver.AdvanceAsync(
                bitLockerNotReadyScope.Facade,
                bitLockerNotReadyScope.Facade.Verify(),
                CancellationToken.None).GetAwaiter().GetResult().Succeeded);
        }
        RecoverySnapshot bitLockerNotReadyBefore = bitLockerNotReadyScope.Facade.Verify();
        int bitLockerNotReadyCount = bitLockerNotReadyScope.RecordCount;
        WorkflowStepResult bitLockerNotReady = bitLockerNotReadyDriver.AdvanceAsync(
            bitLockerNotReadyScope.Facade,
            bitLockerNotReadyBefore,
            CancellationToken.None).GetAwaiter().GetResult();
        RecoverySnapshot bitLockerNotReadyAfter = bitLockerNotReadyScope.Facade.Verify();
        Require(bitLockerNotReady.Succeeded);
        Require(bitLockerNotReady.Stop ==
            ProductionProofAdvanceStop.SecurityReadbackRequired);
        Require(bitLockerNotReadyScope.RecordCount == bitLockerNotReadyCount);
        Require(!bitLockerNotReadyAfter.FailureRecorded);
        Require(bitLockerNotReadyAfter.RequiredSecurityReadbacks.SequenceEqual(
            bitLockerNotReadyBefore.RequiredSecurityReadbacks,
            StringComparer.Ordinal));
    }

    private static void StrictCliTests()
    {
        string expectedPin = Digest('a');
        Require(OperatorContract.PublicCode == "WVAC_PROOF_OPERATOR_V2");
        Require(PreapprovalReadinessRequest.Parse(ExactRequestBytes(
            OperatorContract.PreapprovalRequestSchema,
            expectedPin)).ExpectedPinSetSha256 == expectedPin);
        using (PreflightRequest parsedPreflight = PreflightRequest.Parse(ExactRequestBytes(
                   OperatorContract.PreflightRequestSchema,
                   expectedPin)))
        {
            Require(parsedPreflight.ExpectedPinSetSha256 == expectedPin);
            byte[] envelope = parsedPreflight.CloneOwnerGrantEnvelope();
            try
            {
                OwnerApprovalSigningRequestV4 parsedSigningRequest =
                    DetachedOwnerGrantVerifierV4.ReadSigningRequest(envelope);
                Require(parsedSigningRequest.RunId == TestRunId);
                Require(parsedSigningRequest.TargetScopeSha256 ==
                    ManifestV2.ComputeTargetScope(TestRunId));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
        Require(AdvanceRequest.Parse(ExactRequestBytes(
            OperatorContract.AdvanceRequestSchema,
            expectedPin)).ExpectedPinSetSha256 == expectedPin);
        Require(StatusRequest.Parse(ExactRequestBytes(
            OperatorContract.StatusRequestSchema,
            expectedPin)).ExpectedPinSetSha256 == expectedPin);

        (string Name, object? Value)[] forbiddenCallerClaims =
        [
            ("ownerApprovalConfirmed", true),
            ("recoveryMaterialAccessConfirmed", true),
            ("action", "install"),
            ("path", @"C:\private\operator-state.json"),
            ("selector", new Dictionary<string, object?> { ["device"] = "raw-device" }),
            ("runId", TestRunId),
            ("proofPlanSha256", Digest('b')),
            ("preflightEvidenceSha256", Digest('c')),
            ("preflightBindingSha256", Digest('d')),
            ("preflightEvidence", new Dictionary<string, object?> { ["raw"] = "evidence" }),
            ("safety", new Dictionary<string, object?> { ["safe"] = true }),
            ("trials", 18),
        ];
        foreach ((string name, object? value) in forbiddenCallerClaims)
        {
            ExpectExtraRejected(
                OperatorContract.PreapprovalRequestSchema,
                name,
                value,
                PreapprovalReadinessRequest.Parse);
            ExpectExtraRejected(
                OperatorContract.PreflightRequestSchema,
                name,
                value,
                PreflightRequest.Parse);
            ExpectExtraRejected(
                OperatorContract.AdvanceRequestSchema,
                name,
                value,
                AdvanceRequest.Parse);
            ExpectExtraRejected(
                OperatorContract.StatusRequestSchema,
                name,
                value,
                StatusRequest.Parse);
        }

        byte[] duplicate = Encoding.UTF8.GetBytes(
            $"{{\"schema\":\"{OperatorContract.StatusRequestSchema}\",\"expectedPinSetSha256\":\"{Digest('a')}\",\"expectedPinSetSha256\":\"{Digest('a')}\"}}");
        ExpectReason(() => StatusRequest.Parse(duplicate), OperatorReason.InvalidRequest);

        byte[] oversized = new byte[OperatorContract.RunRequestMaximumBytes + 1];
        Array.Fill(oversized, (byte)'a');
        using MemoryStream oversizedInput = new(oversized, writable: false);
        ExpectReason(
            () => StrictJson.ReadBounded(oversizedInput, OperatorContract.RunRequestMaximumBytes),
            OperatorReason.InvalidRequest);
        CryptographicOperations.ZeroMemory(oversized);

        byte[] oversizedPreflight = new byte[
            OperatorContract.PreflightRequestMaximumBytes + 1];
        Array.Fill(oversizedPreflight, (byte)'a');
        using MemoryStream oversizedPreflightInput = new(
            oversizedPreflight,
            writable: false);
        ExpectReason(
            () => StrictJson.ReadBounded(
                oversizedPreflightInput,
                OperatorContract.PreflightRequestMaximumBytes),
            OperatorReason.InvalidRequest);
        CryptographicOperations.ZeroMemory(oversizedPreflight);
        byte[] missingEnvelope = JsonBytes(new Dictionary<string, object?>
        {
            ["schema"] = OperatorContract.PreflightRequestSchema,
            ["expectedPinSetSha256"] = expectedPin,
        });
        ExpectReason(
            () => PreflightRequest.Parse(missingEnvelope),
            OperatorReason.InvalidRequest);
        Dictionary<string, object?> unknownEnvelope = SyntheticOwnerGrantEnvelope();
        unknownEnvelope["unexpected"] = true;
        byte[] unknownEnvelopeRequest = JsonBytes(new Dictionary<string, object?>
        {
            ["schema"] = OperatorContract.PreflightRequestSchema,
            ["expectedPinSetSha256"] = expectedPin,
            ["ownerGrantEnvelope"] = unknownEnvelope,
        });
        ExpectReason(
            () => PreflightRequest.Parse(unknownEnvelopeRequest),
            OperatorReason.InvalidRequest);
        byte[] oversizedEnvelope = new byte[
            OperatorContract.OwnerGrantEnvelopeMaximumBytes + 1];
        try
        {
            ExpectReason(
                () => new PreflightRequest(expectedPin, oversizedEnvelope),
                OperatorReason.InvalidRequest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(oversizedEnvelope);
        }
        ExpectReason(
            () => PreflightRequest.Parse(ExactRequestBytes(
                OperatorContract.AdvanceRequestSchema,
                expectedPin)),
            OperatorReason.InvalidRequest);

        const string secret = @"C:\private\raw-device-id\SUPER-SECRET";
        byte[] validAdvance = JsonBytes(new Dictionary<string, object?>
        {
            ["schema"] = OperatorContract.AdvanceRequestSchema,
            ["expectedPinSetSha256"] = Digest('a'),
        });
        using MemoryStream input = new(validAdvance, writable: false);
        using MemoryStream output = new();
        int exit = CommandLineHost.RunAsync(
            ["advance", "--request-stdin"],
            input,
            output,
            new ThrowingProofOperator(secret),
            static () => false,
            requireWindows: false,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(exit == 4);
        string publicLine = Encoding.UTF8.GetString(output.ToArray());
        Require(!publicLine.Contains(secret, StringComparison.Ordinal));
        Require(!publicLine.Contains("private", StringComparison.OrdinalIgnoreCase));
        Require(publicLine.Count(static character => character == '\n') == 1);
        using JsonDocument publicDocument = JsonDocument.Parse(publicLine);
        string[] properties = publicDocument.RootElement
            .EnumerateObject()
            .Select(static property => property.Name)
            .ToArray();
        Require(properties.SequenceEqual(OperatorContract.PublicResultProperties, StringComparer.Ordinal));
        Require(publicDocument.RootElement.GetProperty("systemMutated").ValueKind == JsonValueKind.False);
        Require(publicDocument.RootElement.GetProperty("restorationRequired").GetBoolean());
        Require(publicDocument.RootElement.GetProperty("reason").GetString() == "internal_failure");

        byte[] validPreapproval = ExactRequestBytes(
            OperatorContract.PreapprovalRequestSchema,
            expectedPin);
        using MemoryStream preapprovalInput = new(validPreapproval, writable: false);
        using MemoryStream preapprovalOutput = new();
        PreapprovalEvidence preapprovalEvidence = new(
            Digest('1')[..40], Digest('2')[..40], Digest('3')[..40], Digest('4')[..40],
            expectedPin, TrialMatrix.CanonicalSha256, Digest('6'));
        int preapprovalExit = CommandLineHost.RunAsync(
            ["preapproval-readiness", "--request-stdin"],
            preapprovalInput,
            preapprovalOutput,
            new FixedPreapprovalProofOperator(preapprovalEvidence),
            static () => false,
            requireWindows: false,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(preapprovalExit == 0);
        using JsonDocument preapprovalDocument = JsonDocument.Parse(
            preapprovalOutput.ToArray());
        JsonElement preapprovalRoot = preapprovalDocument.RootElement;
        Require(preapprovalRoot.GetProperty("operation").GetString() ==
            "preapproval-readiness");
        Require(preapprovalRoot.GetProperty("ok").GetBoolean());
        Require(preapprovalRoot.GetProperty("gatePassed").GetBoolean());
        Require(!preapprovalRoot.GetProperty("forwardAllowed").GetBoolean());
        Require(!preapprovalRoot.GetProperty("systemMutated").GetBoolean());
        Require(!preapprovalRoot.GetProperty("restorationRequired").GetBoolean());
        JsonElement publicEvidence = preapprovalRoot.GetProperty("evidence");
        Require(publicEvidence.GetProperty("preapprovalEvidenceSha256").GetString() ==
            Digest('6'));
        JsonElement signingRequest = preapprovalRoot.GetProperty("signingRequest");
        Require(signingRequest.GetProperty("schema").GetString() ==
            OperatorContract.OwnerApprovalSigningRequestSchema);
        Require(signingRequest.GetProperty("runId").GetString() == TestRunId);
        Require(signingRequest.GetProperty("preapprovalEvidenceSha256").GetString() ==
            Digest('6'));
        Require(signingRequest.GetProperty("targetScopeSha256").GetString() ==
            ManifestV2.ComputeTargetScope(TestRunId));
        Require(!preapprovalRoot.TryGetProperty("runId", out _));
        Require(!preapprovalRoot.TryGetProperty("approval", out _));

        using MemoryStream unsupportedOutput = new();
        int unsupportedExit = CommandLineHost.RunAsync(
            ["install", secret],
            Stream.Null,
            unsupportedOutput,
            new ThrowingProofOperator(secret),
            static () => false,
            requireWindows: false,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(unsupportedExit == 2);
        Require(!Encoding.UTF8.GetString(unsupportedOutput.ToArray()).Contains(secret, StringComparison.Ordinal));

        using MemoryStream bootstrapFailureInput = new(validAdvance, writable: false);
        using MemoryStream bootstrapFailureOutput = new();
        int bootstrapFailureExit = CommandLineHost.RunAsync(
            ["advance", "--request-stdin"],
            bootstrapFailureInput,
            bootstrapFailureOutput,
            new BootstrapFailureProofOperator(),
            static () => false,
            requireWindows: false,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(bootstrapFailureExit == 4);
        string bootstrapFailurePublic = Encoding.UTF8.GetString(bootstrapFailureOutput.ToArray());
        Require(!bootstrapFailurePublic.Contains(secret, StringComparison.Ordinal));
        using JsonDocument bootstrapFailureDocument = JsonDocument.Parse(bootstrapFailurePublic);
        Require(bootstrapFailureDocument.RootElement.GetProperty("reason").GetString() ==
            "internal_failure");
        Require(bootstrapFailureDocument.RootElement.GetProperty("restorationRequired").GetBoolean());
        Require(bootstrapFailureDocument.RootElement.GetProperty("systemMutated").GetBoolean());

        Func<bool>[] isolatedSelftestFailures =
        [
            static () => false,
            () => throw new InvalidOperationException(secret),
        ];
        foreach (Func<bool> isolatedFailure in isolatedSelftestFailures)
        {
            using MemoryStream isolatedOutput = new();
            int isolatedExit = CommandLineHost.RunIsolatedSelftestAsync(
                isolatedOutput,
                isolatedFailure,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(isolatedExit == 1);
            string isolatedPublic = Encoding.UTF8.GetString(isolatedOutput.ToArray());
            Require(!isolatedPublic.Contains(secret, StringComparison.Ordinal));
            using JsonDocument isolatedDocument = JsonDocument.Parse(isolatedPublic);
            Require(!isolatedDocument.RootElement.GetProperty("ok").GetBoolean());
            Require(!isolatedDocument.RootElement.GetProperty("restorationRequired").GetBoolean());
            Require(!isolatedDocument.RootElement.GetProperty("systemMutated").GetBoolean());
            Require(isolatedDocument.RootElement.GetProperty("reason").GetString() ==
                "selftest_failed");
        }
    }

    private static void ProcessShapeTests()
    {
        FixedProcessRequest readiness = FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness);
        Require(readiness.Executable == FixedExecutable.WindowsPowerShell);
        Require(readiness.Arguments.SequenceEqual(
            [
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                @".\tools\Get-WvacV1Readiness.ps1",
            ],
            StringComparer.Ordinal));
        Require(readiness.Stdin.Length == 0);
        Require(FixedProcessCatalog.Validate(readiness));

        FixedProcessRequest addRoot =
            FixedProcessCatalog.CreateAddRootDevice(TestRunId);
        Require(addRoot.Executable == FixedExecutable.DevGen);
        Require(addRoot.Arguments.SequenceEqual(
        [
            "/add", "/bus", "ROOT", "/instanceid",
            "WVAC_" + Guid.ParseExact(TestRunId, "D").ToString("N")
                .ToUpperInvariant(),
            "/hardwareid", "Root\\FukaminVirtualAudioCable",
        ], StringComparer.Ordinal));
        Require(FixedProcessCatalog.Validate(addRoot));
        ExpectReason(
            () => FixedProcessCatalog.CreateAddRootDevice(
                TestRunId.ToUpperInvariant()),
            OperatorReason.ProcessRejected);

        (FixedProcessRequest observer, string observerRunSetId) =
            FixedProcessCatalog.CreateInstallObserver();
        Require(Guid.TryParseExact(observerRunSetId, "D", out Guid observerRunId) &&
            observerRunId.Version == 4);
        Require(observer.Executable == FixedExecutable.Node);
        Require(observer.Arguments.SequenceEqual(
        [
            "scripts/windows/default-endpoint-observer.mjs", "check",
            "--duration-ms", "600000", "--heartbeat-ms", "250",
            "--run-set-id", observerRunSetId, "--emit-ready",
        ], StringComparer.Ordinal));
        Require(observer.Timeout == TimeSpan.FromMinutes(11));
        Require(FixedProcessCatalog.Validate(observer));

        TrialDefinition trial = TrialMatrix.All[0];
        (FixedProcessRequest trialObserver, string trialRunSetId) =
            FixedProcessCatalog.CreateTrialObserver(trial);
        Require(Guid.TryParseExact(trialRunSetId, "D", out Guid trialRunId) &&
            trialRunId.Version == 4);
        Require(trialObserver.Executable == FixedExecutable.Node);
        Require(trialObserver.Arguments.SequenceEqual(
        [
            "scripts/windows/default-endpoint-observer.mjs", "check",
            "--duration-ms", trial.ObserverDurationMilliseconds.ToString(),
            "--heartbeat-ms", "250", "--run-set-id", trialRunSetId,
            "--emit-ready",
        ], StringComparer.Ordinal));
        Require(FixedProcessCatalog.Validate(trialObserver));

        byte[] attestedSecret = Enumerable.Range(1, 32)
            .Select(static value => (byte)value).ToArray();
        FixedProcessRequest attested =
            FixedProcessCatalog.CreateLiveAudioAttestedProbe(
                new EndpointSelectorAsset(
                    TestRunId,
                    "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
                        Guid.ParseExact(TestRunId, "D").ToString("N")
                            .ToUpperInvariant(),
                    "oem42.inf"),
                attestedSecret);
        Require(attested.Executable == FixedExecutable.LiveAudio);
        Require(attested.Arguments.SequenceEqual(
            ["probe-attested", "--selector-stdin"], StringComparer.Ordinal));
        Require(attested.RequiresAuditedSecretChannel &&
            attested.Secret.AsSpan().SequenceEqual(attestedSecret));
        Require(FixedProcessCatalog.Validate(attested));
        CryptographicOperations.ZeroMemory(attested.Secret);
        CryptographicOperations.ZeroMemory(attestedSecret);

        byte[] trialSecret = Enumerable.Range(2, 32)
            .Select(static value => (byte)value).ToArray();
        FixedProcessRequest trialVerify = FixedProcessCatalog.CreateTrialVerify(
            trial,
            new EndpointSelectorAsset(
                TestRunId,
                "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
                    Guid.ParseExact(TestRunId, "D").ToString("N")
                        .ToUpperInvariant(),
                "oem42.inf"),
            trialSecret);
        Require(trialVerify.Executable == FixedExecutable.LiveAudio);
        Require(trialVerify.Arguments.SequenceEqual(
        [
            "verify", "--selector-stdin", "--mode", trial.Mode,
            "--case", trial.Case, "--seconds", trial.Seconds.ToString(),
        ], StringComparer.Ordinal));
        Require(trialVerify.RequiresAuditedSecretChannel &&
            trialVerify.Secret.AsSpan().SequenceEqual(trialSecret));
        Require(FixedProcessCatalog.Validate(trialVerify));
        CryptographicOperations.ZeroMemory(trialVerify.Secret);
        CryptographicOperations.ZeroMemory(trialSecret);

        foreach (FixedProcessOperation installOperation in new[]
        {
            FixedProcessOperation.AddRootDevice,
            FixedProcessOperation.AddDriverPackage,
            FixedProcessOperation.LiveAudioAttestedProbe,
            FixedProcessOperation.ChappyInstallObserver,
            FixedProcessOperation.LiveAudioTrialVerify,
            FixedProcessOperation.ChappyTrialObserver,
        })
        {
            ExpectReason(
                () => FixedProcessCatalog.Create(installOperation),
                OperatorReason.ProcessRejected);
        }

        string exactRoot = "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
            Guid.ParseExact(TestRunId, "D").ToString("N").ToUpperInvariant();
        Require(WindowsInstalledDriverPackageForwardReader
            .RootBindingMatchesForSelfTest(
                exactRoot,
                "oem42.inf",
                exactRoot,
                ["Root\\FukaminVirtualAudioCable"],
                "Root\\FukaminVirtualAudioCable",
                "wvac",
                "Fukamin Lab",
                "OEM42.INF",
                started: true,
                problemNumber: 0));
        Require(!WindowsInstalledDriverPackageForwardReader
            .RootBindingMatchesForSelfTest(
                exactRoot,
                "oem42.inf",
                exactRoot,
                ["Root\\FukaminVirtualAudioCable"],
                "Root\\FukaminVirtualAudioCable",
                "wvac",
                "Fukamin Lab",
                "oem43.inf",
                started: true,
                problemNumber: 0));
        Require(!WindowsInstalledDriverPackageForwardReader
            .RootBindingMatchesForSelfTest(
                exactRoot,
                "oem42.inf",
                exactRoot.ToLowerInvariant(),
                ["Root\\FukaminVirtualAudioCable"],
                "Root\\FukaminVirtualAudioCable",
                "wvac",
                "Fukamin Lab",
                "oem42.inf",
                started: true,
                problemNumber: 0));
        using ProcessExecutionResult processDidNotRun = new(
            ProcessExecutionStatus.Completed,
            exitCode: 0,
            stdout: [],
            stdoutBytes: 0,
            stdoutSha256: StrictJson.Sha256Hex([]),
            stderrBytes: 0,
            stderrSha256: StrictJson.Sha256Hex([]),
            processMayBeAlive: false,
            exitDrainUncertain: false,
            processMayHaveRun: false);
        Require(!ProductionInstallWindowSession
            .AcceptsMutationProcessResultForSelfTest(processDidNotRun));

        FixedProcessRequest resumeBitLocker = FixedProcessCatalog.Create(
            FixedProcessOperation.ResumeBitLockerSystemVolume);
        Require(resumeBitLocker.Executable == FixedExecutable.WindowsPowerShell);
        Require(resumeBitLocker.Arguments.Take(6).SequenceEqual(
            [
                "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                "Bypass", "-Command",
            ],
            StringComparer.Ordinal));
        Require(resumeBitLocker.Arguments.Count == 7);
        Require(resumeBitLocker.Arguments[6].Contains(
            "Import-Module -Name $module -Force -ErrorAction Stop",
            StringComparison.Ordinal));
        Require(resumeBitLocker.Arguments[6].Contains(
            "Resume-BitLocker -MountPoint 'C:' -Confirm:$false -ErrorAction Stop | Out-Null",
            StringComparison.Ordinal));
        Require(resumeBitLocker.Stdin.Length == 0);
        Require(resumeBitLocker.MaximumStdinBytes == 0);
        Require(FixedProcessCatalog.Validate(resumeBitLocker));
        Require(FixedProcessCatalog.AllowedEnvironmentNames(resumeBitLocker.Operation)
            .SequenceEqual(["SystemRoot", "WINDIR"], StringComparer.Ordinal));

        FixedProcessRequest deletePackage =
            FixedProcessCatalog.CreateDeleteDriverPackage("oem42.inf");
        Require(deletePackage.Executable == FixedExecutable.PnpUtil);
        Require(deletePackage.Arguments.SequenceEqual(
            ["/delete-driver", "oem42.inf"],
            StringComparer.Ordinal));
        Require(deletePackage.Stdin.Length == 0);
        Require(deletePackage.MaximumStdinBytes == 0);
        Require(deletePackage.Timeout == TimeSpan.FromMinutes(2));
        Require(FixedProcessCatalog.Validate(deletePackage));
        Require(FixedProcessCatalog.AllowedEnvironmentNames(deletePackage.Operation)
            .SequenceEqual(["SystemRoot", "WINDIR"], StringComparer.Ordinal));
        ExpectReason(
            () => FixedProcessCatalog.Create(FixedProcessOperation.DeleteDriverPackage),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => FixedProcessCatalog.CreateDeleteDriverPackage("OEM42.INF"),
            OperatorReason.ProcessRejected);
        FixedProcessRequest forbiddenDeletePackage = new(
            FixedProcessOperation.DeleteDriverPackage,
            FixedExecutable.PnpUtil,
            ["/delete-driver", "oem42.inf", "/force"],
            [],
            deletePackage.MaximumStdinBytes,
            deletePackage.MaximumStdoutBytes,
            deletePackage.MaximumStderrBytes,
            deletePackage.Timeout);
        Require(!FixedProcessCatalog.Validate(forbiddenDeletePackage));

        string signedPackageDirectory = Path.GetFullPath(Path.Combine(
            Path.GetTempPath(), "wvac-fixed-process-shape", "assets", "package"));
        string thumbprint = new('A', 40);
        FixedProcessRequest forgedSignedRequest = new(
            FixedProcessOperation.SignRunCopySys,
            FixedExecutable.SignTool,
            [
                "sign", "/q", "/fd", "SHA256", "/sm", "/s", "My", "/sha1",
                thumbprint, Path.Combine(signedPackageDirectory, "wvac.sys"),
            ],
            [],
            maximumStdinBytes: 0,
            maximumStdoutBytes: 64 * 1024,
            maximumStderrBytes: 64 * 1024,
            timeout: TimeSpan.FromMinutes(2));
        Require(!FixedProcessCatalog.Validate(forgedSignedRequest));

        FixedProcessRequest tampered = new(
            FixedProcessOperation.CollectReadiness,
            FixedExecutable.WindowsPowerShell,
            [.. readiness.Arguments, "-Unexpected"],
            [],
            readiness.MaximumStdinBytes,
            readiness.MaximumStdoutBytes,
            readiness.MaximumStderrBytes,
            readiness.Timeout);
        Require(!FixedProcessCatalog.Validate(tampered));

        byte[] invalidStdin = Encoding.UTF8.GetBytes("validation-secret");
        FixedProcessRequest invalidRequest = new(
            FixedProcessOperation.CollectReadiness,
            FixedExecutable.WindowsPowerShell,
            [.. readiness.Arguments, "--unexpected"],
            invalidStdin,
            maximumStdinBytes: 1024,
            maximumStdoutBytes: 16 * 1024,
            maximumStderrBytes: 4096,
            timeout: TimeSpan.FromSeconds(30));
        FakeChildProcess invalidChild = new([], [], exitInitially: false);
        FakeProcessFactory invalidProcesses = new(invalidChild);
        FixedProcessRunner invalidRunner = CreateRunner(
            invalidChild,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(),
            invalidProcesses);
        using ProcessExecutionResult invalidResult = invalidRunner.RunAsync(
            invalidRequest,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(invalidResult.Status == ProcessExecutionStatus.Rejected);
        Require(invalidRequest.Stdin.All(static value => value == 0));
        Require(invalidProcesses.CreateCount == 0);
        bool unexpectedReady = false;
        using ProcessExecutionResult nonObserverReady = invalidRunner
            .RunWithReadySignalAsync(
                FixedProcessCatalog.Create(
                    FixedProcessOperation.CollectReadiness),
                _ => unexpectedReady = true,
                CancellationToken.None).GetAwaiter().GetResult();
        Require(nonObserverReady.Status == ProcessExecutionStatus.Rejected);
        Require(!unexpectedReady && invalidProcesses.CreateCount == 0);
        CryptographicOperations.ZeroMemory(invalidStdin);

        FixedProcessRunner runner = new(new DisallowedEnvironmentResolver());
        using ProcessExecutionResult rejected = runner.RunAsync(
            readiness,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(rejected.Status == ProcessExecutionStatus.Rejected);
        Require(rejected.Stdout.Length == 0);
        string[] propertyNames = typeof(ProcessExecutionResult)
            .GetProperties(System.Reflection.BindingFlags.Instance |
                System.Reflection.BindingFlags.NonPublic |
                System.Reflection.BindingFlags.Public)
            .Select(static property => property.Name)
            .ToArray();
        Require(!propertyNames.Contains("Error", StringComparer.Ordinal));
        Require(!propertyNames.Contains("ErrorText", StringComparer.Ordinal));
        Require(!propertyNames.Contains("Stderr", StringComparer.Ordinal));

        ExpectReason(
            () => FixedProcessCatalog.Create(FixedProcessOperation.LiveAudioSnapshotDigest),
            OperatorReason.ProcessRejected);
        byte[] shortSecret = Enumerable.Range(0, 31).Select(static value => (byte)value).ToArray();
        ExpectReason(
            () => FixedProcessCatalog.Create(
                FixedProcessOperation.LiveAudioSnapshotDigest,
                secret: shortSecret),
            OperatorReason.ProcessRejected);
        CryptographicOperations.ZeroMemory(shortSecret);

        byte[] secret = Enumerable.Range(1, 32).Select(static value => (byte)value).ToArray();
        FixedProcessRequest liveAudio = FixedProcessCatalog.Create(
            FixedProcessOperation.LiveAudioSnapshotDigest,
            secret: secret);
        Require(liveAudio.Arguments.SequenceEqual(["snapshot-digest"], StringComparer.Ordinal));
        Require(liveAudio.Stdin.Length == 0);
        Require(liveAudio.Secret.AsSpan().SequenceEqual(secret));
        Require(liveAudio.RequiresAuditedSecretChannel);
        FakeChildProcess secretChild = new([], [], exitInitially: false);
        FakeProcessFactory secretProcesses = new(secretChild)
        {
            SupportsAuditedSecretChannel = false,
        };
        FixedProcessRunner secretRunner = CreateRunner(
            secretChild,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(),
            secretProcesses);
        using ProcessExecutionResult disabledSecret = secretRunner.RunAsync(
            liveAudio,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(disabledSecret.Status == ProcessExecutionStatus.SecretChannelUnavailable);
        Require(secretProcesses.CreateCount == 0);
        Require(liveAudio.Secret.All(static value => value == 0));
        CryptographicOperations.ZeroMemory(secret);
    }

    private static void ProcessLifetimeTests()
    {
        PreCancelledRequestNeverCreatesChild();
        CancellationAfterAssignmentNeverResumesChild();
        MembershipDriftAfterContainmentNeverResumesChild();
        OutputMembershipDriftAfterContainmentNeverResumesChild();
        CancellationImmediatelyBeforeNativeResumeNeverRuns();
        CancellationImmediatelyAfterNativeResumeTerminates();
        BindingBreakAfterAssignmentNeverResumesChild();
        BindingBreakImmediatelyBeforeNativeResumeNeverRuns();
        BindingBreakDuringSecretWriteRejectsEvidence();
        BindingBreakDuringStdinWriteRejectsEvidence();
        BindingBreakWhileAwaitingExitRejectsEvidence();
        UntrustedBindingNeverCreatesChild();
        NotCreatedIsDistinguishedFromCleanupUncertain();
        CreatedCleanupUncertainIsReported();
        ThrowingFactoryIsCleanupUncertain();
        CreatedWithNullProcessIsCleanupUncertain();
        AssignmentFailureNeverResumesChild();
        OverflowTerminatesPromptly();
        TimeoutTerminatesPromptly();
        BlockedStdinWriteCancellationIsBounded();
        NeverCompletingStdinWriteRetainsLeaseUntilCompletion();
        BlockedStdinCloseTimeoutIsBounded();
        SecretProducerHandlePolicyIsExact();
        ExactSecretIsWrittenAndClosedWithoutLeakage();
        SecretWriteTimeoutIsBounded();
        SecretWriteCancellationIsBounded();
        NeverCompletingSecretWriteRetainsLeaseUntilCompletion();
        DelayedDescendantMustReachZero();
        ActiveProcessReadbackFailureIsUncertain();
        TerminationFailureIsUncertain();
        StderrIsNeverRetained();
    }

    private static void FixedBindingAndNativeSmokePureTests()
    {
        IReadOnlyList<FixedBindingPath> pnputilClosure =
            ProductionFixedProcessBindingCatalog.CreatePnpUtilExecutableClosure(
                @"C:\Windows\System32",
                @"C:\Windows\System32\pnputil.exe");
        Require(pnputilClosure.Count == 1);
        Require(pnputilClosure[0].Kind == FixedBindingPathKind.File);
        Require(pnputilClosure[0].LogicalId == "system/pnputil.exe");
        Require(pnputilClosure[0].Path == @"C:\Windows\System32\pnputil.exe");
        using (IFixedFileIdentityLease pnputilLease =
            new PureIdentityReader().OpenVerified(pnputilClosure[0]))
        {
            Dictionary<string, FixedFileIdentity> pnputilIdentity = new(StringComparer.Ordinal)
            {
                [pnputilClosure[0].LogicalId] = pnputilLease.Identity,
            };
            Require(PinBoundProcessBindingController.ComputePnpUtilToolPin(
                pnputilIdentity) == pnputilLease.Identity.Sha256);
        }

        string expectedPin = BuildVerifiedPinSample(out byte[] pinSample);
        try
        {
            FixedProcessRequest collect = FixedProcessCatalog.CreateCollectPins(expectedPin);
            Require(collect.Arguments.SequenceEqual(
            [
                "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", @".\tools\Get-WvacX64ProofPins.ps1", "-ExpectedPinSetSha256",
                expectedPin,
            ], StringComparer.Ordinal));
            Require(FixedProcessCatalog.Validate(collect));
            ExpectReason(
                () => FixedProcessCatalog.CreateCollectPins(expectedPin.ToUpperInvariant()),
                OperatorReason.ProcessRejected);

            foreach (FixedProcessOperation operation in Enum.GetValues<FixedProcessOperation>())
            {
                if (operation is FixedProcessOperation.CollectPins or
                    FixedProcessOperation.AddRootDevice or
                    FixedProcessOperation.AddDriverPackage or
                    FixedProcessOperation.DeleteDriverPackage or
                    FixedProcessOperation.LiveAudioAttestedProbe or
                    FixedProcessOperation.ChappyInstallObserver or
                    FixedProcessOperation.LiveAudioTrialVerify or
                    FixedProcessOperation.ChappyTrialObserver or
                    FixedProcessOperation.SignRunCopySys or
                    FixedProcessOperation.RegenerateRunCopyCatalog or
                    FixedProcessOperation.SignRunCopyCatalog or
                    FixedProcessOperation.VerifyRunCopySysSignature or
                    FixedProcessOperation.VerifyRunCopyCatalogSignature or
                    FixedProcessOperation.VerifyRunCopySysCatalogMembership or
                    FixedProcessOperation.VerifyRunCopyInfCatalogMembership)
                {
                    continue;
                }
                byte[]? secret = operation is FixedProcessOperation.LiveAudioSnapshotDigest or
                    FixedProcessOperation.NativeSmokeRoundTrip or
                    FixedProcessOperation.NativeSmokeTimeout or
                    FixedProcessOperation.NativeSmokeCancellation
                        ? Enumerable.Range(1, 32).Select(static value => (byte)value).ToArray()
                        : null;
                try
                {
                    FixedProcessRequest request = FixedProcessCatalog.Create(
                        operation,
                        secret ?? []);
                    Require(FixedProcessCatalog.Validate(request));
                    if (operation == FixedProcessOperation.CollectPrivateSecurityReadback)
                    {
                        Require(request.Arguments[^1] == "-PrivateSecurityReadback");
                    }
                    else
                    {
                        Require(request.Arguments.All(static value =>
                            !value.Contains("private", StringComparison.OrdinalIgnoreCase)));
                    }
                    Require(FixedProcessCatalog.AllowedEnvironmentNames(operation).All(name =>
                        !FixedProcessCatalog.IsForbiddenEnvironmentName(name)));
                }
                finally
                {
                    if (secret is not null)
                    {
                        CryptographicOperations.ZeroMemory(secret);
                    }
                }
            }

            FixedProcessRequest smoke = FixedProcessCatalog.Create(
                FixedProcessOperation.NativeSmokeRoundTrip,
                Enumerable.Range(1, 32).Select(static value => (byte)value).ToArray());
            Require(NativeProcessSmoke.IsExactRoundTripArguments(smoke.Arguments));
            System.Diagnostics.ProcessStartInfo start = new() { FileName = @"C:\fixed\proof.exe" };
            foreach (string argument in smoke.Arguments)
            {
                start.ArgumentList.Add(argument);
            }
            string commandLine = WindowsFixedChildProcessFactory.BuildCommandLine(start).ToString();
            Require(commandLine.Contains("\"\"", StringComparison.Ordinal));
            Require(commandLine.Contains("quote\\\"value", StringComparison.Ordinal));
            Require(commandLine.Contains("trailing\\\\\"", StringComparison.Ordinal));
            Require(NativeProcessSmoke.IsOptInCommand(
                [NativeProcessSmoke.PublicCommand, NativeProcessSmoke.PublicOptIn]));
            Require(!NativeProcessSmoke.IsOptInCommand(
                [NativeProcessSmoke.PublicCommand, NativeProcessSmoke.PublicOptIn, "extra"]));
            Require(!ProductionFixedProcessBindingCatalog.IsProductionSessionOperation(
                FixedProcessOperation.WvacCoreTests));
            Require(!ProductionFixedProcessBindingCatalog.IsProductionSessionOperation(
                FixedProcessOperation.WvacNativeTests));
            Require(!ProductionFixedProcessBindingCatalog.IsProductionSessionOperation(
                FixedProcessOperation.ChappyTests));
            Require(ProductionFixedProcessBindingCatalog.IsProductionSessionOperation(
                FixedProcessOperation.CollectReadiness));
            Require(ProductionFixedProcessBindingCatalog.IsProductionSessionOperation(
                FixedProcessOperation.DeleteDriverPackage));

            IReadOnlyList<FixedBindingPath> smokePaths =
            [
                new FixedBindingPath(
                    "smoke/executable",
                    @"C:\fixed\proof.exe",
                    FixedBindingPathKind.File),
                new FixedBindingPath(
                    "smoke/dependency",
                    @"C:\fixed\proof.dll",
                    FixedBindingPathKind.File),
            ];
            PureIdentityReader smokeIdentities = new();
            NativeProcessSmoke.NativeSmokeBindingVerifier smokeBindings = new(
                smokePaths,
                smokeIdentities,
                @"C:\fixed\proof.exe");
            FixedProcessLocation smokeLocation = new(
                @"C:\fixed\proof.exe",
                @"C:\fixed",
                new Dictionary<string, string>(StringComparer.Ordinal));
            using (IFixedProcessBindingLease lease = smokeBindings.TryAcquire(
                smoke,
                smokeLocation) ?? throw new InvalidOperationException())
            {
                Require(lease.ConfirmBeforeExecution());
                Require(lease.ConfirmAfterExecution());
            }
            smokeIdentities.DriftLogicalId = "smoke/dependency";
            Require(smokeBindings.TryAcquire(smoke, smokeLocation) is null);

            PureIdentityReader smokeBreakIdentities = new();
            NativeProcessSmoke.NativeSmokeBindingVerifier smokeBreakBindings = new(
                smokePaths,
                smokeBreakIdentities,
                @"C:\fixed\proof.exe");
            using (IFixedProcessBindingLease lease = smokeBreakBindings.TryAcquire(
                smoke,
                smokeLocation) ?? throw new InvalidOperationException())
            {
                Require(lease.ConfirmBeforeExecution());
                Require(smokeBreakIdentities.RequestBreak("smoke/dependency") == 1);
                Require(lease.BreakRequested.Wait(TimeSpan.FromSeconds(2)));
                Require(!lease.ConfirmAfterExecution());
                lease.ReportBreakContainment(processTreeStopped: true);
            }
            Require(smokeBreakIdentities.ActiveLeaseCount == 0);
            Require(smokeBreakBindings.TryAcquire(smoke, smokeLocation) is null);

            PureIdentityReader smokePostIdentities = new();
            NativeProcessSmoke.NativeSmokeBindingVerifier smokePostBindings = new(
                smokePaths,
                smokePostIdentities,
                @"C:\fixed\proof.exe");
            using (IFixedProcessBindingLease lease = smokePostBindings.TryAcquire(
                smoke,
                smokeLocation) ?? throw new InvalidOperationException())
            {
                Require(lease.ConfirmBeforeExecution());
                smokePostIdentities.DriftLogicalId = "smoke/dependency";
                Require(!lease.ConfirmAfterExecution());
            }
            Require(smokePostBindings.TryAcquire(smoke, smokeLocation) is null);

            NativeProcessSmoke.NativeSmokeBindingVerifier smokeSkippedPreBindings = new(
                smokePaths,
                new PureIdentityReader(),
                @"C:\fixed\proof.exe");
            using (IFixedProcessBindingLease lease = smokeSkippedPreBindings.TryAcquire(
                smoke,
                smokeLocation) ?? throw new InvalidOperationException())
            {
                Require(!lease.ConfirmAfterExecution());
            }
            Require(smokeSkippedPreBindings.TryAcquire(smoke, smokeLocation) is null);

            PureIdentityReader smokePreIdentities = new();
            NativeProcessSmoke.NativeSmokeBindingVerifier smokePreBindings = new(
                smokePaths,
                smokePreIdentities,
                @"C:\fixed\proof.exe");
            using (IFixedProcessBindingLease lease = smokePreBindings.TryAcquire(
                smoke,
                smokeLocation) ?? throw new InvalidOperationException())
            {
                smokePreIdentities.DriftLogicalId = "smoke/dependency";
                Require(!lease.ConfirmBeforeExecution());
                Require(!lease.ConfirmAfterExecution());
            }
            Require(smokePreBindings.TryAcquire(smoke, smokeLocation) is null);

            IReadOnlyList<FixedBindingPath> rollForwardPaths =
            [
                smokePaths[0],
                new FixedBindingPath(
                    "smoke/dependency",
                    @"C:\fixed\runtime\10.0.2\proof.dll",
                    FixedBindingPathKind.File),
            ];
            IReadOnlyList<FixedBindingPath> currentSmokePaths = smokePaths;
            int baselineProviderReads = 0;
            ExpectReason(
                () => _ = new NativeProcessSmoke.NativeSmokeBindingVerifier(
                    () => ++baselineProviderReads == 1 ? smokePaths : rollForwardPaths,
                    new PureIdentityReader(),
                    @"C:\fixed\proof.exe"),
                OperatorReason.ProcessRejected);
            Require(baselineProviderReads == 2);

            int acquireProviderReads = 0;
            NativeProcessSmoke.NativeSmokeBindingVerifier rollForwardDuringAcquire = new(
                () => ++acquireProviderReads <= 3 ? smokePaths : rollForwardPaths,
                new PureIdentityReader(),
                @"C:\fixed\proof.exe");
            Require(acquireProviderReads == 2);
            Require(rollForwardDuringAcquire.TryAcquire(smoke, smokeLocation) is null);
            Require(acquireProviderReads == 4);
            Require(rollForwardDuringAcquire.TryAcquire(smoke, smokeLocation) is null);

            NativeProcessSmoke.NativeSmokeBindingVerifier rollForwardBeforeAcquire = new(
                () => currentSmokePaths,
                new PureIdentityReader(),
                @"C:\fixed\proof.exe");
            currentSmokePaths = rollForwardPaths;
            Require(rollForwardBeforeAcquire.TryAcquire(smoke, smokeLocation) is null);

            currentSmokePaths = smokePaths;
            NativeProcessSmoke.NativeSmokeBindingVerifier rollForwardAfterExecution = new(
                () => currentSmokePaths,
                new PureIdentityReader(),
                @"C:\fixed\proof.exe");
            using (IFixedProcessBindingLease lease = rollForwardAfterExecution.TryAcquire(
                smoke,
                smokeLocation) ?? throw new InvalidOperationException())
            {
                Require(lease.ConfirmBeforeExecution());
                currentSmokePaths = rollForwardPaths;
                Require(!lease.ConfirmAfterExecution());
            }
            Require(rollForwardAfterExecution.TryAcquire(smoke, smokeLocation) is null);

            byte[] smokeSecret = Enumerable.Range(1, 32)
                .Select(static value => (byte)value).ToArray();
            byte[] challenge = FixedProcessCatalog.CloneNativeSmokeChallenge();
            byte[]? validChildResult = null;
            byte[]? tamperedChildResult = null;
            try
            {
                string hmac = Convert.ToHexString(HMACSHA256.HashData(smokeSecret, challenge))
                    .ToLowerInvariant();
                Dictionary<string, object?> childResult = new()
                {
                    ["schema"] = NativeProcessSmoke.ChildResultSchema,
                    ["argvExact"] = true,
                    ["environmentExact"] = true,
                    ["inJob"] = true,
                    ["secretExact32AndEof"] = true,
                    ["sentinelExcluded"] = true,
                    ["stdinExact"] = true,
                    ["challengeHmacSha256"] = hmac,
                    ["evidenceSha256"] = NativeProcessSmoke.ExpectedEvidenceSha256(),
                };
                validChildResult = StrictJson.Canonicalize(StrictJson.ToElement(childResult));
                Require(NativeProcessSmoke.TryVerifyRoundTripChildResult(
                    validChildResult,
                    smokeSecret,
                    out string verifiedEvidence));
                Require(verifiedEvidence == NativeProcessSmoke.ExpectedEvidenceSha256());
                childResult["evidenceSha256"] = DifferentDigest(verifiedEvidence);
                tamperedChildResult = StrictJson.Canonicalize(StrictJson.ToElement(childResult));
                Require(!NativeProcessSmoke.TryVerifyRoundTripChildResult(
                    tamperedChildResult,
                    smokeSecret,
                    out _));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(smokeSecret);
                CryptographicOperations.ZeroMemory(challenge);
                if (validChildResult is not null)
                {
                    CryptographicOperations.ZeroMemory(validChildResult);
                }
                if (tamperedChildResult is not null)
                {
                    CryptographicOperations.ZeroMemory(tamperedChildResult);
                }
            }

            VerifiedPinSet parsed = VerifiedPinSetParser.Parse(pinSample, expectedPin);
            try
            {
                Require(parsed.PinSetSha256 == expectedPin);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(parsed.Canonical);
            }

            PureBindingCatalog catalog = new();
            string[] expectedOutputMembershipIds =
            [
                "output/live-audio/membership",
                "output/proof-operator/membership",
                "output/protected-receipts/membership",
            ];
            foreach (FixedProcessOperation operation in catalog.SessionOperations)
            {
                string[] actualOutputMembershipIds = catalog.GetBindingPaths(operation)
                    .Where(static path =>
                        path.Kind == FixedBindingPathKind.OutputDirectoryMembership)
                    .Select(static path => path.LogicalId)
                    .OrderBy(static value => value, StringComparer.Ordinal)
                    .ToArray();
                Require(actualOutputMembershipIds.SequenceEqual(
                    expectedOutputMembershipIds,
                    StringComparer.Ordinal));
            }
            PureIdentityReader identities = new();
            PinBoundProcessBindingController controller = new(catalog, identities);
            FixedProcessLocation location = catalog.Resolve(
                FixedProcessOperation.CollectPins,
                FixedExecutable.WindowsPowerShell);
            using (IFixedProcessBindingLease first = controller.TryAcquire(collect, location) ??
                throw new InvalidOperationException())
            {
                Require(first.ConfirmBeforeExecution());
                Require(first.ConfirmAfterExecution());
            }
            using (IFixedProcessBindingLease second = controller.TryAcquire(collect, location) ??
                throw new InvalidOperationException())
            {
                Require(second.ConfirmBeforeExecution());
                Require(second.ConfirmAfterExecution());
            }
            Require(controller.Activate(expectedPin, pinSample, pinSample));
            Require(controller.IsActive);

            PureBindingCatalog driverPackageCatalog = new(includeDriverPackageRollback: true);
            PinBoundProcessBindingController driverPackageController = new(
                driverPackageCatalog,
                new PureIdentityReader());
            ActivatePureController(
                driverPackageController,
                driverPackageCatalog,
                expectedPin,
                pinSample);
            Require(driverPackageController.IsActive);

            PureIdentityReader driverPackagePinMismatchIdentities = new()
            {
                DriftLogicalId = "system/pnputil.exe",
            };
            PinBoundProcessBindingController driverPackagePinMismatch = new(
                driverPackageCatalog,
                driverPackagePinMismatchIdentities);
            ConfirmPureBootstrap(
                driverPackagePinMismatch,
                collect,
                driverPackageCatalog.Resolve(collect.Operation, collect.Executable));
            Require(!driverPackagePinMismatch.Activate(expectedPin, pinSample, pinSample));
            Require(driverPackagePinMismatch.IsPoisoned);

            FixedProcessRequest readiness = FixedProcessCatalog.Create(
                FixedProcessOperation.CollectReadiness);
            FixedProcessLocation readinessLocation = catalog.Resolve(
                readiness.Operation,
                readiness.Executable);
            string[] readinessLogicalIds = catalog.GetBindingPaths(
                    FixedProcessOperation.CollectReadiness)
                .Select(static value => value.LogicalId)
                .OrderBy(static value => value, StringComparer.Ordinal)
                .ToArray();
            Require(readinessLogicalIds.SequenceEqual(
                ProductionFixedProcessBindingCatalog.RequiredReadinessLogicalIdsForSelfTest
                    .Concat(
                    [
                        "loader/app/windows-powershell/file/0000",
                        "loader/app/windows-powershell/membership",
                        "loader/cwd/wvac/membership",
                        "output/live-audio/membership",
                        "output/proof-operator/membership",
                        "output/protected-receipts/membership",
                    ])
                    .OrderBy(static value => value, StringComparer.Ordinal),
                StringComparer.Ordinal));
            FixedProcessLocation spoofedLocation = readinessLocation with
            {
                Environment = new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["SystemRoot"] = @"C:\spoof",
                },
            };
            Require(controller.TryAcquire(readiness, spoofedLocation) is null);
            Require(controller.IsActive);
            using (IFixedProcessBindingLease sessionLease = controller.TryAcquire(
                readiness,
                readinessLocation) ?? throw new InvalidOperationException())
            {
                Require(sessionLease.ConfirmBeforeExecution());
                Require(sessionLease.ConfirmAfterExecution());
            }
            Require(controller.IsActive);
            identities.DriftLogicalId = "readiness/package-inf";
            Require(controller.TryAcquire(
                readiness,
                readinessLocation) is null);
            Require(controller.IsPoisoned);

            PureIdentityReader readinessPostIdentities = new();
            PinBoundProcessBindingController readinessPost = new(
                catalog,
                readinessPostIdentities);
            using (IFixedProcessBindingLease first = readinessPost.TryAcquire(
                collect,
                location) ?? throw new InvalidOperationException())
            {
                Require(first.ConfirmBeforeExecution());
                Require(first.ConfirmAfterExecution());
            }
            using (IFixedProcessBindingLease second = readinessPost.TryAcquire(
                collect,
                location) ?? throw new InvalidOperationException())
            {
                Require(second.ConfirmBeforeExecution());
                Require(second.ConfirmAfterExecution());
            }
            Require(readinessPost.Activate(expectedPin, pinSample, pinSample));
            using (IFixedProcessBindingLease readinessLease = readinessPost.TryAcquire(
                readiness,
                readinessLocation) ?? throw new InvalidOperationException())
            {
                Require(readinessLease.ConfirmBeforeExecution());
                readinessPostIdentities.DriftLogicalId = "readiness/devgen";
                Require(!readinessLease.ConfirmAfterExecution());
            }
            Require(readinessPost.IsPoisoned);

            PureIdentityReader activationDriftIdentities = new();
            PinBoundProcessBindingController activationDrift = new(
                catalog,
                activationDriftIdentities);
            using (IFixedProcessBindingLease first = activationDrift.TryAcquire(
                collect,
                location) ?? throw new InvalidOperationException())
            {
                Require(first.ConfirmBeforeExecution());
                Require(first.ConfirmAfterExecution());
            }
            using (IFixedProcessBindingLease second = activationDrift.TryAcquire(
                collect,
                location) ?? throw new InvalidOperationException())
            {
                Require(second.ConfirmBeforeExecution());
                Require(second.ConfirmAfterExecution());
            }
            activationDriftIdentities.DriftLogicalId = "readiness/signtool";
            Require(!activationDrift.Activate(expectedPin, pinSample, pinSample));
            Require(activationDrift.IsPoisoned);

            PureIdentityReader namespaceBreakIdentities = new();
            PinBoundProcessBindingController namespaceBreakController = new(
                catalog,
                namespaceBreakIdentities);
            ActivatePureController(
                namespaceBreakController,
                catalog,
                expectedPin,
                pinSample);
            using (IFixedProcessBindingLease namespaceBreakLease =
                namespaceBreakController.TryAcquire(readiness, readinessLocation) ??
                    throw new InvalidOperationException())
            {
                Require(namespaceBreakLease.ConfirmBeforeExecution());
                Require(namespaceBreakIdentities.RequestBreak(
                    "loader/cwd/wvac/membership") == 1);
                Require(namespaceBreakLease.BreakRequested.Wait(TimeSpan.FromSeconds(2)));
                Require(namespaceBreakController.IsPoisoned);
                Require(!namespaceBreakLease.ConfirmAfterExecution());
                namespaceBreakLease.ReportBreakContainment(processTreeStopped: true);
            }
            Require(namespaceBreakIdentities.ActiveLeaseCount == 0);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pinSample);
        }
    }

    private static void DotnetMembershipBindingPureTests()
    {
        string[] baselineNames = ["6.0.35", "8.0.11", "10.0.11"];
        string baseline = WindowsFixedFileIdentityReader
            .ComputeVersionDirectoryMembershipSha256(baselineNames);
        string inserted = WindowsFixedFileIdentityReader
            .ComputeVersionDirectoryMembershipSha256(
                [.. baselineNames, "10.0.12"]);
        string removed = WindowsFixedFileIdentityReader
            .ComputeVersionDirectoryMembershipSha256(["6.0.35", "10.0.11"]);
        string renamed = WindowsFixedFileIdentityReader
            .ComputeVersionDirectoryMembershipSha256(["6.0.35", "8.0.11", "10.0.12"]);
        Require(new[] { baseline, inserted, removed, renamed }
            .Distinct(StringComparer.Ordinal).Count() == 4);
        Require(baseline == WindowsFixedFileIdentityReader
            .ComputeVersionDirectoryMembershipSha256(baselineNames.Reverse()));
        ExpectReason(
            () => WindowsFixedFileIdentityReader.ComputeVersionDirectoryMembershipSha256(
                ["10.0.11", "10.0.11"]),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => WindowsFixedFileIdentityReader.ComputeVersionDirectoryMembershipSha256(
                ["10.0.11", "not-a-version"]),
            OperatorReason.ProcessRejected);

        string expectedPin = BuildVerifiedPinSample(out byte[] pinSample);
        try
        {
            foreach (string membershipLogicalId in new[]
            {
                "dotnet/runtime-parent-membership",
                "dotnet/hostfxr-parent-membership",
            })
            {
                PureBindingCatalog catalog = new();
                FixedProcessRequest collect = FixedProcessCatalog.CreateCollectPins(expectedPin);
                FixedProcessLocation collectLocation = catalog.Resolve(
                    collect.Operation,
                    collect.Executable);

                PureIdentityReader catalogDriftIdentities = new()
                {
                    DriftLogicalId = membershipLogicalId,
                };
                PinBoundProcessBindingController catalogDrift = new(
                    catalog,
                    catalogDriftIdentities);
                Require(catalogDrift.TryAcquire(collect, collectLocation) is null);
                Require(catalogDrift.IsPoisoned);

                PureIdentityReader catalogSecondReadIdentities = new()
                {
                    DriftAfterOpenLogicalId = membershipLogicalId,
                };
                PinBoundProcessBindingController catalogSecondRead = new(
                    catalog,
                    catalogSecondReadIdentities);
                Require(catalogSecondRead.TryAcquire(collect, collectLocation) is null);
                Require(catalogSecondRead.IsPoisoned);

                PureIdentityReader activationDriftIdentities = new();
                PinBoundProcessBindingController activationDrift = new(
                    catalog,
                    activationDriftIdentities);
                ConfirmPureBootstrap(activationDrift, collect, collectLocation);
                activationDriftIdentities.DriftLogicalId = membershipLogicalId;
                Require(!activationDrift.Activate(expectedPin, pinSample, pinSample));
                Require(activationDrift.IsPoisoned);

                PureIdentityReader activationSecondReadIdentities = new();
                PinBoundProcessBindingController activationSecondRead = new(
                    catalog,
                    activationSecondReadIdentities);
                ConfirmPureBootstrap(activationSecondRead, collect, collectLocation);
                activationSecondReadIdentities.DriftAfterOpenLogicalId = membershipLogicalId;
                Require(!activationSecondRead.Activate(expectedPin, pinSample, pinSample));
                Require(activationSecondRead.IsPoisoned);

                PureIdentityReader acquireDriftIdentities = new();
                PinBoundProcessBindingController acquireDrift = new(
                    catalog,
                    acquireDriftIdentities);
                ActivatePureController(acquireDrift, catalog, expectedPin, pinSample);
                FixedProcessRequest managed = FixedProcessCatalog.Create(
                    FixedProcessOperation.ProtectedReceiptsSelftest);
                try
                {
                    FixedProcessLocation managedLocation = catalog.Resolve(
                        managed.Operation,
                        managed.Executable);
                    acquireDriftIdentities.DriftLogicalId = membershipLogicalId;
                    Require(acquireDrift.TryAcquire(managed, managedLocation) is null);
                    Require(acquireDrift.IsPoisoned);

                    PureIdentityReader acquireSecondReadIdentities = new();
                    PinBoundProcessBindingController acquireSecondRead = new(
                        catalog,
                        acquireSecondReadIdentities);
                    ActivatePureController(
                        acquireSecondRead,
                        catalog,
                        expectedPin,
                        pinSample);
                    acquireSecondReadIdentities.DriftAfterOpenLogicalId = membershipLogicalId;
                    Require(acquireSecondRead.TryAcquire(managed, managedLocation) is null);
                    Require(acquireSecondRead.IsPoisoned);

                    PureIdentityReader heldLeaseDriftIdentities = new();
                    PinBoundProcessBindingController heldLeaseDrift = new(
                        catalog,
                        heldLeaseDriftIdentities);
                    ActivatePureController(
                        heldLeaseDrift,
                        catalog,
                        expectedPin,
                        pinSample);
                    using IFixedProcessBindingLease held = heldLeaseDrift.TryAcquire(
                        managed,
                        managedLocation) ?? throw new InvalidOperationException();
                    Require(held.ConfirmBeforeExecution());
                    heldLeaseDriftIdentities.DriftLogicalId = membershipLogicalId;
                    Require(!held.ConfirmAfterExecution());
                    Require(heldLeaseDrift.IsPoisoned);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(managed.Stdin);
                    CryptographicOperations.ZeroMemory(managed.Secret);
                    CryptographicOperations.ZeroMemory(collect.Stdin);
                    CryptographicOperations.ZeroMemory(collect.Secret);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pinSample);
        }
    }

    private static void OutputMembershipBindingPureTests()
    {
        string[] baselineNames =
        [
            "Microsoft.Windows.SDK.NET.dll",
            "Wvac.Component.dll",
            "Wvac.Component.exe",
            "Wvac.Component.pdb",
            "Wvac.Component.runtimeconfig.json",
        ];
        string baseline = WindowsFixedFileIdentityReader
            .ComputeOutputDirectoryMembershipSha256(baselineNames);
        string added = WindowsFixedFileIdentityReader
            .ComputeOutputDirectoryMembershipSha256([.. baselineNames, "CfgMgr32.dll"]);
        string deleted = WindowsFixedFileIdentityReader
            .ComputeOutputDirectoryMembershipSha256(baselineNames.Where(static name =>
                name != "Wvac.Component.pdb"));
        string renamed = WindowsFixedFileIdentityReader
            .ComputeOutputDirectoryMembershipSha256(baselineNames.Select(static name =>
                name == "Wvac.Component.pdb" ? "Wvac.Component.old.pdb" : name));
        Require(new[] { baseline, added, deleted, renamed }
            .Distinct(StringComparer.Ordinal).Count() == 4);
        Require(baseline == WindowsFixedFileIdentityReader
            .ComputeOutputDirectoryMembershipSha256(baselineNames.Reverse()));
        Require(WindowsFixedFileIdentityReader.ComputeOutputDirectoryMembershipSha256(
                ["10.0.11", "10.0.12"]) !=
            WindowsFixedFileIdentityReader.ComputeVersionDirectoryMembershipSha256(
                ["10.0.11", "10.0.12"]));
        ExpectReason(
            () => WindowsFixedFileIdentityReader.ComputeOutputDirectoryMembershipSha256([]),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => WindowsFixedFileIdentityReader.ComputeOutputDirectoryMembershipSha256(
                ["component.dll", "COMPONENT.DLL"]),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => WindowsFixedFileIdentityReader.ComputeOutputDirectoryMembershipSha256(
                [@"nested\component.dll"]),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => WindowsFixedFileIdentityReader.ComputeOutputDirectoryMembershipSha256(
                ["component.dll:stream"]),
            OperatorReason.ProcessRejected);

        string expectedPin = BuildVerifiedPinSample(out byte[] pinSample);
        try
        {
            foreach ((string logicalId, FixedProcessOperation operation) in
            new (string, FixedProcessOperation)[]
            {
                ("output/proof-operator/membership", FixedProcessOperation.CollectReadiness),
                ("output/protected-receipts/membership",
                    FixedProcessOperation.ProtectedReceiptsSelftest),
                ("output/live-audio/membership", FixedProcessOperation.LiveAudioSelftest),
            })
            {
                PureBindingCatalog catalog = new();
                PureIdentityReader identities = new();
                PinBoundProcessBindingController controller = new(catalog, identities);
                ActivatePureController(controller, catalog, expectedPin, pinSample);
                FixedProcessRequest request = FixedProcessCatalog.Create(operation);
                try
                {
                    FixedProcessLocation location = catalog.Resolve(
                        request.Operation,
                        request.Executable);
                    using IFixedProcessBindingLease lease = controller.TryAcquire(
                        request,
                        location) ?? throw new InvalidOperationException();
                    Require(lease.ConfirmBeforeExecution());
                    identities.DriftLogicalId = logicalId;
                    Require(!lease.ConfirmAfterExecution());
                    identities.DriftLogicalId = null;
                    Require(controller.IsPoisoned);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(request.Stdin);
                    CryptographicOperations.ZeroMemory(request.Secret);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pinSample);
        }
    }

    private static void ProductionPreflightAdapterPureTests()
    {
        Dictionary<PreflightProcessStep, FixedProcessOperation> expectedOperations = new()
        {
            [PreflightProcessStep.RootAbsentStart] =
                FixedProcessOperation.ProtectedReceiptsRootAbsent,
            [PreflightProcessStep.ReadinessFirst] = FixedProcessOperation.CollectReadiness,
            [PreflightProcessStep.ReadinessSecond] = FixedProcessOperation.CollectReadiness,
            [PreflightProcessStep.BaselineSnapshotFirst] =
                FixedProcessOperation.LiveAudioSnapshotDigest,
            [PreflightProcessStep.BaselineSnapshotSecond] =
                FixedProcessOperation.LiveAudioSnapshotDigest,
            [PreflightProcessStep.DiagnosticProbeFirst] = FixedProcessOperation.LiveAudioProbe,
            [PreflightProcessStep.DiagnosticProbeSecond] = FixedProcessOperation.LiveAudioProbe,
            [PreflightProcessStep.TargetAbsentAttestor] =
                FixedProcessOperation.LiveAudioTargetAbsentAttestorSmoke,
            [PreflightProcessStep.ObserverPreflight] =
                FixedProcessOperation.ChappyObserverPreflight,
            [PreflightProcessStep.OrdinarySnapshotBefore] =
                FixedProcessOperation.LiveAudioSnapshotDigest,
            [PreflightProcessStep.OrdinaryAudioSmoke] =
                FixedProcessOperation.LiveAudioOrdinaryAudioSmoke,
            [PreflightProcessStep.OrdinarySnapshotAfter] =
                FixedProcessOperation.LiveAudioSnapshotDigest,
            [PreflightProcessStep.OrdinaryObserver] =
                FixedProcessOperation.ChappyObserverPreflight,
            [PreflightProcessStep.LiveAudioSelftest] = FixedProcessOperation.LiveAudioSelftest,
            [PreflightProcessStep.ProtectedReceiptsSelftest] =
                FixedProcessOperation.ProtectedReceiptsSelftest,
            [PreflightProcessStep.RootAbsentEnd] =
                FixedProcessOperation.ProtectedReceiptsRootAbsent,
        };
        HashSet<PreflightProcessStep> keyedSteps =
        [
            PreflightProcessStep.BaselineSnapshotFirst,
            PreflightProcessStep.BaselineSnapshotSecond,
            PreflightProcessStep.OrdinarySnapshotBefore,
            PreflightProcessStep.OrdinarySnapshotAfter,
        ];
        Require(expectedOperations.Count == Enum.GetValues<PreflightProcessStep>().Length);
        byte[] privacyKey = Enumerable.Range(1, 32).Select(static value => (byte)value).ToArray();
        try
        {
            foreach (PreflightProcessStep step in Enum.GetValues<PreflightProcessStep>())
            {
                FixedProcessRequest request = ProductionPreflightPinBoundProcessSession.CreateRequest(
                    step,
                    keyedSteps.Contains(step) ? privacyKey : []);
                try
                {
                    Require(request.Operation == expectedOperations[step]);
                    Require(FixedProcessCatalog.Validate(request));
                    Require(keyedSteps.Contains(step)
                        ? request.RequiresAuditedSecretChannel &&
                            request.Secret.AsSpan().SequenceEqual(privacyKey)
                        : !request.RequiresAuditedSecretChannel && request.Secret.Length == 0);
                    Require(request.Operation is not FixedProcessOperation.WvacCoreTests and
                        not FixedProcessOperation.WvacNativeTests and
                        not FixedProcessOperation.ChappyTests);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(request.Stdin);
                    CryptographicOperations.ZeroMemory(request.Secret);
                }
            }

            ExpectReason(
                () => ProductionPreflightPinBoundProcessSession.CreateRequest(
                    PreflightProcessStep.BaselineSnapshotFirst,
                    []),
                OperatorReason.ProcessRejected);
            byte[] shortKey = privacyKey[..31];
            try
            {
                ExpectReason(
                    () => ProductionPreflightPinBoundProcessSession.CreateRequest(
                        PreflightProcessStep.OrdinarySnapshotAfter,
                        shortKey),
                    OperatorReason.ProcessRejected);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(shortKey);
            }
            ExpectReason(
                () => ProductionPreflightPinBoundProcessSession.CreateRequest(
                    PreflightProcessStep.ReadinessFirst,
                    privacyKey),
                OperatorReason.ProcessRejected);

            FixedProcessRequest ordinary = FixedProcessCatalog.Create(
                FixedProcessOperation.LiveAudioOrdinaryAudioSmoke);
            try
            {
                Require(ordinary.Executable == FixedExecutable.LiveAudio);
                Require(ordinary.Arguments.SequenceEqual(
                    ["ordinary-audio-smoke"],
                    StringComparer.Ordinal));
                Require(ordinary.MaximumStdinBytes == 0 && ordinary.Stdin.Length == 0);
                Require(ordinary.MaximumStdoutBytes == 64 * 1024);
                Require(ordinary.MaximumStderrBytes == 4096);
                Require(ordinary.Timeout == TimeSpan.FromMinutes(2));
                Require(FixedProcessCatalog.AllowedEnvironmentNames(ordinary.Operation)
                    .SequenceEqual(["DOTNET_ROOT_X64", "SystemRoot", "WINDIR"],
                        StringComparer.Ordinal));
                Require(ProductionFixedProcessBindingCatalog.IsProductionSessionOperation(
                    ordinary.Operation));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ordinary.Stdin);
                CryptographicOperations.ZeroMemory(ordinary.Secret);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privacyKey);
        }

        string expectedPin = BuildVerifiedPinSample(out byte[] pinSample);
        try
        {
            PureBindingCatalog catalog = new();
            PureIdentityReader identities = new();
            PinBoundProcessBindingController controller = new(catalog, identities);
            PurePinBoundRunner runner = new(catalog, controller, pinSample);
            var factory = new ProductionPreflightPinBoundProcessSessionFactory(controller, runner);
            IPreflightPinBoundProcessSession opened = factory.OpenAsync(
                    expectedPin,
                    CancellationToken.None).GetAwaiter().GetResult() ??
                throw new InvalidOperationException();
            using (opened)
            {
                Require(runner.CallCount == 2);
                Require(runner.ReturnedPinBuffers.Count == 2);
                Require(runner.ReturnedPinBuffers.All(static value =>
                    value.All(static item => item == 0)));
                ExpectReason(
                    () => opened.RunAsync(
                            PreflightProcessStep.ReadinessFirst,
                            ReadOnlyMemory<byte>.Empty,
                            CancellationToken.None)
                        .GetAwaiter().GetResult(),
                    OperatorReason.PinGateFailed);

                byte[] retainedFirst;
                byte[] retainedSecond;
                using (RetainedPreflightPinSamples retained = opened.RetainPinSamples())
                {
                    retainedFirst = retained.First;
                    retainedSecond = retained.Second;
                    Require(retainedFirst.AsSpan().SequenceEqual(pinSample));
                    Require(retainedSecond.AsSpan().SequenceEqual(pinSample));
                    ExpectReason(() => opened.RetainPinSamples(), OperatorReason.PinGateFailed);
                }
                Require(retainedFirst.All(static value => value == 0));
                Require(retainedSecond.All(static value => value == 0));

                identities.DriftLogicalId = "readiness/package-inf";
                using ProcessExecutionResult drift = opened.RunAsync(
                        PreflightProcessStep.ReadinessFirst,
                        ReadOnlyMemory<byte>.Empty,
                        CancellationToken.None).GetAwaiter().GetResult();
                Require(drift.Status == ProcessExecutionStatus.Rejected);
                Require(controller.IsPoisoned);
                Require(runner.CallCount == 3);
                Require(factory.OpenAsync(expectedPin, CancellationToken.None)
                    .GetAwaiter().GetResult() is null);
                Require(runner.CallCount == 3);
            }

            PinBoundProcessBindingController disposalController = new(
                catalog,
                new PureIdentityReader());
            ActivatePureController(disposalController, catalog, expectedPin, pinSample);
            byte[] ownedFirst = pinSample.ToArray();
            byte[] ownedSecond = pinSample.ToArray();
            using (var untransferred = new PinBoundProcessSession(
                disposalController,
                runner,
                ownedFirst,
                ownedSecond))
            {
            }
            Require(ownedFirst.All(static value => value == 0));
            Require(ownedSecond.All(static value => value == 0));
            Require(disposalController.IsPoisoned);

            PinBoundProcessBindingController inactive = new(catalog, new PureIdentityReader());
            byte[] failedFirst = pinSample.ToArray();
            byte[] failedSecond = pinSample.ToArray();
            ExpectReason(
                () => _ = new PinBoundProcessSession(
                    inactive,
                    runner,
                    failedFirst,
                    failedSecond),
                OperatorReason.PinGateFailed);
            Require(failedFirst.All(static value => value == 0));
            Require(failedSecond.All(static value => value == 0));
            Require(inactive.IsPoisoned);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pinSample);
        }
    }

    private static void ActivatePureController(
        PinBoundProcessBindingController controller,
        PureBindingCatalog catalog,
        string expectedPin,
        byte[] pinSample)
    {
        FixedProcessRequest collect = FixedProcessCatalog.CreateCollectPins(expectedPin);
        FixedProcessLocation location = catalog.Resolve(collect.Operation, collect.Executable);
        ConfirmPureBootstrap(controller, collect, location);
        Require(controller.Activate(expectedPin, pinSample, pinSample));
    }

    private static void ConfirmPureBootstrap(
        PinBoundProcessBindingController controller,
        FixedProcessRequest collect,
        FixedProcessLocation location)
    {
        for (int index = 0; index < 2; index++)
        {
            using IFixedProcessBindingLease lease = controller.TryAcquire(collect, location) ??
                throw new InvalidOperationException();
            Require(lease.ConfirmBeforeExecution());
            Require(lease.ConfirmAfterExecution());
        }
    }

    private static string BuildVerifiedPinSample(out byte[] sample)
    {
        Dictionary<string, string> package = new(StringComparer.Ordinal)
        {
            ["inf"] = "731f25e1e30ee649307cb47bb9d0f2051c2cb8a14a35f62bbdbdf377c65d954f",
            ["sys"] = "ee8cea668f2b76ce5417739c1eb664f6ecfa26a926aa161e946306be71c22b2f",
            ["cat"] = "eaf3cd955b8275f79967e05d7704a876877c7b50edda8849f4fc1b3d2825aa5c",
        };
        Dictionary<string, string> tools = new(StringComparer.Ordinal)
        {
            ["readiness"] = PinBoundProcessBindingController.ComputeReadinessToolPin(
                new Dictionary<string, FixedFileIdentity>(StringComparer.Ordinal)
                {
                    ["readiness/script"] = PureIdentity(
                        "readiness/script",
                        FixedBindingPathKind.File,
                        Digest('a')),
                    ["readiness/bcdedit"] = PureIdentity(
                        "readiness/bcdedit",
                        FixedBindingPathKind.File,
                        Digest('a')),
                    ["loader/app/windows-powershell/file/0000"] = PureIdentity(
                        "loader/app/windows-powershell/file/0000",
                        FixedBindingPathKind.File,
                        Digest('a')),
                    ["loader/app/windows-powershell/membership"] = PureIdentity(
                        "loader/app/windows-powershell/membership",
                        FixedBindingPathKind.ExactDirectoryMembership,
                        Digest('7')),
                    ["loader/cwd/wvac/membership"] = PureIdentity(
                        "loader/cwd/wvac/membership",
                        FixedBindingPathKind.ExactDirectoryMembership,
                        Digest('6')),
                }),
            ["observer"] = Digest('2'),
            ["liveHarness"] = Digest('3'),
            ["protectedReceipts"] = Digest('4'),
            ["devgen"] = "ad37b38853566b750bf4b6cb21eefe771e567e6cdb9c7a79c716a0e64bd23170",
            ["inf2cat"] = "b594728d38b271979367abc8060a971b8e42422738009be126710b1f5dd0fcbc",
            ["signtool"] = "010b6a17fd7803e3fc74af1f2e89bbd2bd225aab5f3368f4ed7d7ea4a09eb287",
            ["pnputil"] = Digest('5'),
        };
        Dictionary<string, object?> unsigned = new()
        {
            ["schema"] = "WVAC_X64_VERIFIED_PIN_SET_V1",
            ["mutatesSystem"] = false,
            ["sourceCommit"] = new string('a', 40),
            ["sourceTree"] = new string('b', 40),
            ["observerSourceCommit"] = new string('c', 40),
            ["observerSourceTree"] = new string('d', 40),
            ["packageSha256"] = package,
            ["toolPins"] = tools,
        };
        byte[] canonical = StrictJson.Canonicalize(StrictJson.ToElement(unsigned));
        byte[] prefix = Encoding.UTF8.GetBytes("WVAC_X64_PIN_SET_V1\0pin-set\0");
        string digest;
        try
        {
            digest = Convert.ToHexString(SHA256.HashData([.. prefix, .. canonical]))
                .ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(prefix);
            CryptographicOperations.ZeroMemory(canonical);
        }
        unsigned["pinSetSha256"] = digest;
        byte[] body = StrictJson.Canonicalize(StrictJson.ToElement(unsigned));
        sample = [.. body, (byte)'\n'];
        CryptographicOperations.ZeroMemory(body);
        return digest;
    }

    private static FixedFileIdentity PureIdentity(
        string logicalId,
        FixedBindingPathKind kind,
        string sha256) => new(
            logicalId,
            kind,
            volumeSerialNumber: 1,
            fileIndex: 2,
            length: 3,
            lastWriteFileTime: 4,
            attributes: 0,
            sha256);

    private static void PreCancelledRequestNeverCreatesChild()
    {
        FixedProcessRequest request = CreateStdinTestRequest();
        FakeChildProcess child = new([], [], exitInitially: false);
        FakeProcessFactory processes = new(child);
        FixedProcessRunner runner = CreateRunner(
            child,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(),
            processes);
        using CancellationTokenSource cancellation = new();
        cancellation.Cancel();

        using ProcessExecutionResult result = runner.RunAsync(
            request,
            cancellation.Token).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Cancelled);
        Require(processes.CreateCount == 0);
        Require(child.ResumeCallCount == 0);
        Require(!child.CodeStarted);
        Require(request.Stdin.All(static value => value == 0));
    }

    private static void UntrustedBindingNeverCreatesChild()
    {
        FakeChildProcess child = new([], [], exitInitially: false);
        FakeProcessFactory processes = new(child);
        FixedProcessRunner runner = CreateRunner(
            child,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(),
            processes,
            bindingTrusted: false);

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Rejected);
        Require(processes.CreateCount == 0);
        Require(child.ResumeCallCount == 0);

        FixedProcessRunner defaultRunner = new(new SafeLocationResolver());
        using ProcessExecutionResult defaultResult = defaultRunner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(defaultResult.Status == ProcessExecutionStatus.Rejected);
    }

    private static void CancellationAfterAssignmentNeverResumesChild()
    {
        using CancellationTokenSource cancellation = new();
        FakeChildProcess child = new([], [], exitInitially: false);
        FakeProcessFactory processes = new(child);
        FakeKillOnCloseJob job = new(
            assignSucceeded: true,
            onAssigned: cancellation.Cancel);
        FixedProcessRunner runner = CreateRunner(
            child,
            job,
            new FakeProcessRunnerClock(),
            processes);

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            cancellation.Token).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Cancelled);
        Require(processes.CreateCount == 1);
        Require(child.ResumeCallCount == 0);
        Require(!child.CodeStarted);
        Require(!result.ProcessMayBeAlive);
        Require(!result.ProcessMayHaveRun);
    }

    private static void BindingBreakAfterAssignmentNeverResumesChild()
    {
        FakeBindingLease binding = new();
        FakeChildProcess child = new([], [], exitInitially: false);
        FakeProcessFactory processes = new(child);
        FakeKillOnCloseJob job = new(
            assignSucceeded: true,
            onAssigned: binding.RequestBreak);
        FixedProcessRunner runner = CreateRunner(
            child,
            job,
            new FakeProcessRunnerClock(),
            processes,
            bindingLease: binding);

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Rejected);
        Require(processes.CreateCount == 1);
        Require(child.ResumeCallCount == 0);
        Require(!child.CodeStarted);
        Require(!result.ProcessMayBeAlive);
        Require(!result.ProcessMayHaveRun);
        Require(binding.ReportedProcessTreeStopped == true);
    }

    private static void BindingBreakImmediatelyBeforeNativeResumeNeverRuns()
    {
        FakeBindingLease binding = new();
        FakeChildProcess child = new([], [], exitInitially: false);
        FakeKillOnCloseJob job = new(assignSucceeded: true);
        FakeResumeCancellationSeam seam = new(before: binding.RequestBreak);
        FixedProcessRunner runner = CreateRunner(
            child,
            job,
            new FakeProcessRunnerClock(),
            resumeSeam: seam,
            bindingLease: binding);

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Rejected);
        Require(seam.BeforeCallCount == 1);
        Require(child.ResumeCallCount == 0);
        Require(!child.CodeStarted);
        Require(!result.ProcessMayBeAlive);
        Require(!result.ProcessMayHaveRun);
        Require(binding.ReportedProcessTreeStopped == true);
    }

    private static void BindingBreakDuringSecretWriteRejectsEvidence()
    {
        byte[] secret = Enumerable.Range(1, 32).Select(static value => (byte)value).ToArray();
        FixedProcessRequest request = FixedProcessCatalog.Create(
            FixedProcessOperation.LiveAudioSnapshotDigest,
            secret: secret);
        FakeBindingLease binding = new();
        FakeChildProcess child = new(
            Encoding.UTF8.GetBytes("must-not-be-evidence"),
            [],
            exitInitially: false)
        {
            SecretChannelAvailable = true,
            BlockSecretWrite = true,
            OnSecretWriteStarted = binding.RequestBreak,
        };
        FixedProcessRunner runner = CreateRunner(
            child,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(),
            new FakeProcessFactory(child) { SupportsAuditedSecretChannel = true },
            bindingLease: binding);

        using ProcessExecutionResult result = runner.RunAsync(
            request,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Rejected);
        Require(result.Stdout.Length == 0);
        Require(result.ProcessMayHaveRun);
        Require(!result.ProcessMayBeAlive);
        Require(child.ResumeCallCount == 1);
        Require(binding.ReportedProcessTreeStopped == true);
        Require(request.Secret.All(static value => value == 0));
        CryptographicOperations.ZeroMemory(secret);
    }

    private static void BindingBreakDuringStdinWriteRejectsEvidence()
    {
        FixedProcessRequest request = CreateStdinTestRequest();
        FakeBindingLease binding = new();
        FakeChildProcess child = new(
            Encoding.UTF8.GetBytes("must-not-be-evidence"),
            [],
            exitInitially: false)
        {
            SecretChannelAvailable = true,
            BlockStdinWrite = true,
            OnStdinWriteStarted = binding.RequestBreak,
        };
        FixedProcessRunner runner = CreateRunner(
            child,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(),
            new FakeProcessFactory(child) { SupportsAuditedSecretChannel = true },
            bindingLease: binding);

        using ProcessExecutionResult result = runner.RunAsync(
            request,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Rejected);
        Require(result.Stdout.Length == 0);
        Require(result.ProcessMayHaveRun);
        Require(!result.ProcessMayBeAlive);
        Require(child.ResumeCallCount == 1);
        Require(binding.ReportedProcessTreeStopped == true);
        Require(request.Stdin.All(static value => value == 0));
        Require(request.Secret.All(static value => value == 0));
    }

    private static void BindingBreakWhileAwaitingExitRejectsEvidence()
    {
        FakeBindingLease binding = new();
        FakeChildProcess child = new(
            Encoding.UTF8.GetBytes("must-not-be-evidence"),
            [],
            exitInitially: false);
        FixedProcessRunner runner = CreateRunner(
            child,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(),
            bindingLease: binding);
        Task<ProcessExecutionResult> pending = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).AsTask();
        Require(SpinWait.SpinUntil(
            () => child.ResumeCallCount == 1 && !pending.IsCompleted,
            TimeSpan.FromSeconds(2)));
        binding.RequestBreak();

        using ProcessExecutionResult result = pending.GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Rejected);
        Require(result.Stdout.Length == 0);
        Require(result.ProcessMayHaveRun);
        Require(!result.ProcessMayBeAlive);
        Require(child.ResumeCallCount == 1);
        Require(binding.ReportedProcessTreeStopped == true);
    }

    private static void MembershipDriftAfterContainmentNeverResumesChild()
    {
        string expectedPin = BuildVerifiedPinSample(out byte[] pinSample);
        try
        {
            foreach (string membershipLogicalId in new[]
            {
                "dotnet/runtime-parent-membership",
                "dotnet/hostfxr-parent-membership",
            })
            {
                AssertMembershipDriftAfterContainmentNeverResumesChild(
                    expectedPin,
                    pinSample,
                    FixedProcessOperation.ProtectedReceiptsSelftest,
                    membershipLogicalId,
                    driftRevision: 1);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pinSample);
        }
    }

    private static void OutputMembershipDriftAfterContainmentNeverResumesChild()
    {
        string expectedPin = BuildVerifiedPinSample(out byte[] pinSample);
        try
        {
            foreach ((string membershipLogicalId, FixedProcessOperation operation) in
            new (string, FixedProcessOperation)[]
            {
                ("output/proof-operator/membership", FixedProcessOperation.CollectReadiness),
                ("output/protected-receipts/membership",
                    FixedProcessOperation.ProtectedReceiptsSelftest),
                ("output/live-audio/membership", FixedProcessOperation.LiveAudioSelftest),
            })
            {
                foreach ((string _, int revision) in new (string, int)[]
                {
                    ("sibling-add", 1),
                    ("sibling-delete", 2),
                    ("sibling-rename", 3),
                })
                {
                    AssertMembershipDriftAfterContainmentNeverResumesChild(
                        expectedPin,
                        pinSample,
                        operation,
                        membershipLogicalId,
                        revision);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pinSample);
        }
    }

    private static void AssertMembershipDriftAfterContainmentNeverResumesChild(
        string expectedPin,
        byte[] pinSample,
        FixedProcessOperation operation,
        string membershipLogicalId,
        int driftRevision)
    {
        PureBindingCatalog catalog = new();
        PureIdentityReader identities = new()
        {
            DriftRevision = driftRevision,
        };
        PinBoundProcessBindingController controller = new(catalog, identities);
        ActivatePureController(controller, catalog, expectedPin, pinSample);

        byte[] forgedStdout = Encoding.UTF8.GetBytes("{\"forged\":true}\n");
        try
        {
            FakeChildProcess child = new(forgedStdout, [], exitInitially: false);
            FakeProcessFactory processes = new(child);
            FakeKillOnCloseJob job = new(
                assignSucceeded: true,
                onAssigned: () => identities.DriftLogicalId = membershipLogicalId);
            FixedProcessRunner runner = new(
                catalog,
                controller,
                processes,
                new FakeKillOnCloseJobFactory(job),
                new FakeProcessRunnerClock());
            FixedProcessRequest request = FixedProcessCatalog.Create(operation);

            using ProcessExecutionResult result = runner.RunAsync(
                request,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(result.Status == ProcessExecutionStatus.Rejected);
            Require(result.ExitCode is null);
            Require(result.Stdout.Length == 0 && result.StdoutBytes == 0);
            Require(result.StdoutSha256 == StrictJson.Sha256Hex([]));
            Require(result.StderrBytes == 0);
            Require(!result.ProcessMayHaveRun);
            Require(!result.ProcessMayBeAlive);
            Require(processes.CreateCount == 1);
            Require(child.ResumeCallCount == 0);
            Require(!child.CodeStarted);
            Require(job.TerminateCallCount >= 1);
            Require(controller.IsPoisoned);
            Require(request.Stdin.All(static value => value == 0));
            Require(request.Secret.All(static value => value == 0));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(forgedStdout);
        }
    }

    private static void CancellationImmediatelyBeforeNativeResumeNeverRuns()
    {
        using CancellationTokenSource cancellation = new();
        FakeChildProcess child = new([], [], exitInitially: false);
        FakeKillOnCloseJob job = new(assignSucceeded: true);
        FakeResumeCancellationSeam seam = new(before: cancellation.Cancel);
        FixedProcessRunner runner = CreateRunner(
            child,
            job,
            new FakeProcessRunnerClock(),
            resumeSeam: seam);

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            cancellation.Token).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Cancelled);
        Require(seam.BeforeCallCount == 1);
        Require(seam.AfterCallCount == 0);
        Require(child.ResumeCallCount == 0);
        Require(!child.CodeStarted);
        Require(!result.ProcessMayHaveRun);
        Require(!result.ProcessMayBeAlive);
    }

    private static void CancellationImmediatelyAfterNativeResumeTerminates()
    {
        using CancellationTokenSource cancellation = new();
        FakeChildProcess child = new([], [], exitInitially: false);
        FakeKillOnCloseJob job = new(assignSucceeded: true);
        FakeResumeCancellationSeam seam = new(after: cancellation.Cancel);
        FixedProcessRunner runner = CreateRunner(
            child,
            job,
            new FakeProcessRunnerClock(),
            resumeSeam: seam);

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            cancellation.Token).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Cancelled);
        Require(seam.BeforeCallCount == 1);
        Require(seam.AfterCallCount == 1);
        Require(child.ResumeCallCount == 1);
        Require(child.CodeStarted);
        Require(result.ProcessMayHaveRun);
        Require(!result.ProcessMayBeAlive);
        Require(job.TerminateCallCount >= 1);
    }

    private static void CreatedCleanupUncertainIsReported()
    {
        FakeChildProcess child = new([], [], exitInitially: false);
        FakeProcessFactory processes = new(child)
        {
            CreateStatus = FixedChildCreateStatus.CreatedCleanupUncertain,
        };
        FixedProcessRunner runner = CreateRunner(
            child,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(),
            processes);

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.StartFailed);
        Require(result.ProcessMayBeAlive);
        Require(result.ExitDrainUncertain);
        Require(result.ProcessMayHaveRun);
        Require(processes.CreateCount == 1);
        Require(child.ResumeCallCount == 0);
    }

    private static void NotCreatedIsDistinguishedFromCleanupUncertain()
    {
        FakeChildProcess child = new([], [], exitInitially: false);
        FakeProcessFactory processes = new(child)
        {
            CreateStatus = FixedChildCreateStatus.NotCreated,
        };
        FixedProcessRunner runner = CreateRunner(
            child,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(),
            processes);

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.StartFailed);
        Require(!result.ProcessMayBeAlive);
        Require(!result.ExitDrainUncertain);
        Require(!result.ProcessMayHaveRun);
        Require(processes.CreateCount == 1);
        Require(child.ResumeCallCount == 0);
    }

    private static void ThrowingFactoryIsCleanupUncertain()
    {
        FakeChildProcess child = new([], [], exitInitially: false);
        FakeProcessFactory processes = new(child)
        {
            ThrowOnCreate = true,
        };
        FixedProcessRunner runner = CreateRunner(
            child,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(),
            processes);

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.StartFailed);
        Require(result.ProcessMayBeAlive);
        Require(result.ExitDrainUncertain);
        Require(result.ProcessMayHaveRun);
        Require(processes.CreateCount == 1);
        Require(child.ResumeCallCount == 0);
        Require(!child.CodeStarted);
    }

    private static void CreatedWithNullProcessIsCleanupUncertain()
    {
        FakeChildProcess child = new([], [], exitInitially: false);
        FakeProcessFactory processes = new(child)
        {
            CreateResultOverride = new FixedChildCreateResult(
                FixedChildCreateStatus.Created,
                Process: null),
        };
        FixedProcessRunner runner = CreateRunner(
            child,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(),
            processes);

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.StartFailed);
        Require(result.ProcessMayBeAlive);
        Require(result.ExitDrainUncertain);
        Require(result.ProcessMayHaveRun);
        Require(processes.CreateCount == 1);
        Require(child.ResumeCallCount == 0);
        Require(!child.CodeStarted);
    }

    private static void AssignmentFailureNeverResumesChild()
    {
        FakeChildProcess child = new([], [], exitInitially: false);
        FakeKillOnCloseJob job = new(assignSucceeded: false);
        FixedProcessRunner runner = CreateRunner(child, job, new FakeProcessRunnerClock());

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.ContainmentUnavailable);
        Require(!result.ProcessMayBeAlive);
        Require(child.ResumeCallCount == 0);
        Require(!child.CodeStarted);
        Require(child.TerminateDirectCallCount == 1);
    }

    private static void OverflowTerminatesPromptly()
    {
        FixedProcessRequest request = FixedProcessCatalog.Create(
            FixedProcessOperation.CollectReadiness);
        byte[] raw = new byte[request.MaximumStdoutBytes + 1];
        Array.Fill(raw, (byte)'x');
        FakeChildProcess child = new(raw, Encoding.UTF8.GetBytes("raw-stderr-secret"), exitInitially: false);
        FakeKillOnCloseJob job = new(assignSucceeded: true);
        FixedProcessRunner runner = CreateRunner(child, job, new FakeProcessRunnerClock());

        using ProcessExecutionResult result = runner.RunAsync(
            request,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.OutputLimitExceeded);
        Require(!result.ProcessMayBeAlive);
        Require(!result.ExitDrainUncertain);
        Require(result.Stdout.Length == 0);
        Require(result.StdoutBytes == raw.Length);
        Require(job.TerminateCallCount >= 1);
        Require(child.TerminateDirectCallCount == 0);
        CryptographicOperations.ZeroMemory(raw);
    }

    private static void TimeoutTerminatesPromptly()
    {
        FakeChildProcess child = new([], [], exitInitially: false);
        FakeKillOnCloseJob job = new(assignSucceeded: true);
        FakeProcessRunnerClock clock = new(operationTimeoutImmediately: true);
        FixedProcessRunner runner = CreateRunner(child, job, clock);

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.TimedOut);
        Require(!result.ProcessMayBeAlive);
        Require(job.TerminateCallCount >= 1);
    }

    private static void BlockedStdinWriteCancellationIsBounded()
    {
        FixedProcessRequest request = CreateStdinTestRequest();
        byte[] stdin = request.Stdin.ToArray();
        using CancellationTokenSource cancellation = new();
        FakeChildProcess child = new([], [], exitInitially: false)
        {
            SecretChannelAvailable = true,
            BlockStdinWrite = true,
            OnStdinWriteStarted = cancellation.Cancel,
            OnStdinWriteObserved = () => Require(request.Stdin.All(static value => value == 0)),
        };
        FakeKillOnCloseJob job = new(assignSucceeded: true);
        FixedProcessRunner runner = CreateRunner(
            child,
            job,
            new FakeProcessRunnerClock(),
            new FakeProcessFactory(child) { SupportsAuditedSecretChannel = true });

        using ProcessExecutionResult result = runner.RunAsync(
            request,
            cancellation.Token).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Cancelled);
        Require(!result.ProcessMayBeAlive);
        Require(job.TerminateCallCount >= 1);
        Require(child.AbortStdinCallCount >= 1);
        Require(child.ResumeCallCount == 1);
        Require(request.Stdin.All(static value => value == 0));
        CryptographicOperations.ZeroMemory(stdin);
    }

    private static void NeverCompletingStdinWriteRetainsLeaseUntilCompletion()
    {
        FixedProcessRequest request = CreateStdinTestRequest();
        byte[] stdin = request.Stdin.ToArray();
        using CancellationTokenSource cancellation = new();
        FakeChildProcess child = new([], [], exitInitially: false)
        {
            SecretChannelAvailable = true,
            BlockStdinWrite = true,
            AbortCompletesStdinOperations = false,
            OnStdinWriteStarted = cancellation.Cancel,
        };
        FakeKillOnCloseJob job = new(assignSucceeded: true);
        FakeProcessRunnerClock clock = new(cleanupDeadlineImmediately: true);
        FixedProcessRunner runner = CreateRunner(
            child,
            job,
            clock,
            new FakeProcessFactory(child) { SupportsAuditedSecretChannel = true });

        using ProcessExecutionResult result = runner.RunAsync(
            request,
            cancellation.Token).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Cancelled);
        Require(!result.ProcessMayBeAlive);
        Require(result.ExitDrainUncertain);
        Require(result.ProcessMayHaveRun);
        Require(request.Stdin.All(static value => value == 0));
        byte[] pendingLease = child.PendingStdinLease ?? throw new InvalidOperationException();
        Require(pendingLease.AsSpan().SequenceEqual(stdin));

        child.CompleteBlockedStdinWrite();
        Require(SpinWait.SpinUntil(
            () => pendingLease.All(static value => value == 0),
            TimeSpan.FromSeconds(2)));
        CryptographicOperations.ZeroMemory(stdin);
    }

    private static void BlockedStdinCloseTimeoutIsBounded()
    {
        FixedProcessRequest request = CreateStdinTestRequest();
        byte[] stdin = request.Stdin.ToArray();
        FakeChildProcess child = new([], [], exitInitially: false)
        {
            SecretChannelAvailable = true,
            BlockStdinComplete = true,
        };
        FakeKillOnCloseJob job = new(assignSucceeded: true);
        FakeProcessRunnerClock clock = new(operationTimeoutImmediately: true);
        FixedProcessRunner runner = CreateRunner(
            child,
            job,
            clock,
            new FakeProcessFactory(child) { SupportsAuditedSecretChannel = true });

        using ProcessExecutionResult result = runner.RunAsync(
            request,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.TimedOut);
        Require(!result.ProcessMayBeAlive);
        Require(child.AbortStdinCallCount >= 1);
        Require(request.Stdin.All(static value => value == 0));
        CryptographicOperations.ZeroMemory(stdin);
    }

    private static void SecretProducerHandlePolicyIsExact()
    {
        IntPtr stdinRead = new(10);
        IntPtr stdoutWrite = new(11);
        IntPtr stderrWrite = new(12);
        IntPtr secretRead = new(13);
        IntPtr secretWrite = new(14);
        FixedChildHandlePlan plan = WindowsFixedChildProcessFactory.BuildHandlePlan(
            stdinRead,
            stdoutWrite,
            stderrWrite,
            secretRead,
            secretWrite);
        Require(plan.InheritedHandles.SequenceEqual(
            [stdinRead, stdoutWrite, stderrWrite, secretRead]));
        Require(!plan.InheritedHandles.Contains(secretWrite));
        Require(plan.SecretRead == secretRead);
        Require(plan.SecretWrite == secretWrite);

        Dictionary<string, string?> environment =
            WindowsFixedChildProcessFactory.BuildChildEnvironment(
                new Dictionary<string, string?>(),
                secretRead);
        Require(environment.Count == 1);
        Require(environment.TryGetValue(
            WindowsFixedChildProcessFactory.SecretPipeHandleEnvironmentVariable,
            out string? handleText));
        Require(handleText == "13");
        Require(!environment.ContainsKey(
            WindowsFixedChildProcessFactory.LegacySecretEnvironmentVariable));
        Require(!handleText!.StartsWith('0'));

        ExpectReason(
            () => WindowsFixedChildProcessFactory.BuildChildEnvironment(
                new Dictionary<string, string?>
                {
                    [WindowsFixedChildProcessFactory.LegacySecretEnvironmentVariable] =
                        "legacy-secret",
                },
                secretRead),
            OperatorReason.ProcessRejected);
        ExpectReason(
            () => WindowsFixedChildProcessFactory.BuildChildEnvironment(
                new Dictionary<string, string?>
                {
                    [WindowsFixedChildProcessFactory.SecretPipeHandleEnvironmentVariable] = "13",
                },
                secretRead),
            OperatorReason.ProcessRejected);
    }

    private static void ExactSecretIsWrittenAndClosedWithoutLeakage()
    {
        byte[] secret = Enumerable.Range(1, 32).Select(static value => (byte)value).ToArray();
        string expectedDigest = Convert.ToHexString(SHA256.HashData(secret)).ToLowerInvariant();
        string secretHex = Convert.ToHexString(secret);
        FixedProcessRequest request = FixedProcessCatalog.Create(
            FixedProcessOperation.LiveAudioSnapshotDigest,
            secret: secret);
        FakeChildProcess child = new(
            Encoding.UTF8.GetBytes("{\"code\":\"privacy_safe\"}"),
            [],
            exitInitially: true)
        {
            SecretChannelAvailable = true,
            OnSecretWriteObserved = () =>
                Require(request.Secret.All(static value => value == 0)),
        };
        FakeProcessFactory processes = new(child)
        {
            SupportsAuditedSecretChannel = true,
        };
        FixedProcessRunner runner = CreateRunner(
            child,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(),
            processes);

        using ProcessExecutionResult result = runner.RunAsync(
            request,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Completed);
        Require(result.ProcessMayHaveRun);
        Require(!result.ProcessMayBeAlive);
        Require(processes.CreateCount == 1);
        Require(processes.LastCreateSecretChannel);
        System.Diagnostics.ProcessStartInfo startInfo = processes.LastStartInfo ??
            throw new InvalidOperationException();
        Require(startInfo.ArgumentList.SequenceEqual(["snapshot-digest"]));
        Require(startInfo.Environment.Count == 0);
        Require(!startInfo.ArgumentList.Any(
            value => value.Contains(secretHex, StringComparison.OrdinalIgnoreCase)));
        Require(child.SecretPayloadLength == 32);
        Require(child.SecretPayloadSha256 == expectedDigest);
        Require(child.SecretCompleteCallCount == 1);
        Require(request.Secret.All(static value => value == 0));
        Require(!Encoding.UTF8.GetString(result.Stdout)
            .Contains(secretHex, StringComparison.OrdinalIgnoreCase));
        CryptographicOperations.ZeroMemory(secret);
    }

    private static void SecretWriteTimeoutIsBounded()
    {
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        FixedProcessRequest request = FixedProcessCatalog.Create(
            FixedProcessOperation.LiveAudioSnapshotDigest,
            secret: secret);
        FakeChildProcess child = new([], [], exitInitially: false)
        {
            SecretChannelAvailable = true,
            BlockSecretWrite = true,
        };
        FakeProcessFactory processes = new(child)
        {
            SupportsAuditedSecretChannel = true,
        };
        FixedProcessRunner runner = CreateRunner(
            child,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(operationTimeoutImmediately: true),
            processes);

        using ProcessExecutionResult result = runner.RunAsync(
            request,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.TimedOut);
        Require(result.ProcessMayHaveRun);
        Require(!result.ProcessMayBeAlive);
        Require(child.AbortSecretCallCount >= 1);
        Require(request.Secret.All(static value => value == 0));
        CryptographicOperations.ZeroMemory(secret);
    }

    private static void SecretWriteCancellationIsBounded()
    {
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        FixedProcessRequest request = FixedProcessCatalog.Create(
            FixedProcessOperation.LiveAudioSnapshotDigest,
            secret: secret);
        using CancellationTokenSource cancellation = new();
        FakeChildProcess child = new([], [], exitInitially: false)
        {
            SecretChannelAvailable = true,
            BlockSecretWrite = true,
            OnSecretWriteStarted = cancellation.Cancel,
        };
        FakeProcessFactory processes = new(child)
        {
            SupportsAuditedSecretChannel = true,
        };
        FixedProcessRunner runner = CreateRunner(
            child,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(),
            processes);

        using ProcessExecutionResult result = runner.RunAsync(
            request,
            cancellation.Token).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Cancelled);
        Require(result.ProcessMayHaveRun);
        Require(!result.ProcessMayBeAlive);
        Require(child.AbortSecretCallCount >= 1);
        Require(request.Secret.All(static value => value == 0));
        CryptographicOperations.ZeroMemory(secret);
    }

    private static void NeverCompletingSecretWriteRetainsLeaseUntilCompletion()
    {
        byte[] secret = Enumerable.Range(1, 32).Select(static value => (byte)value).ToArray();
        FixedProcessRequest request = FixedProcessCatalog.Create(
            FixedProcessOperation.LiveAudioSnapshotDigest,
            secret: secret);
        using CancellationTokenSource cancellation = new();
        FakeChildProcess child = new([], [], exitInitially: false)
        {
            SecretChannelAvailable = true,
            BlockSecretWrite = true,
            AbortCompletesSecretOperations = false,
            OnSecretWriteStarted = cancellation.Cancel,
        };
        FakeProcessFactory processes = new(child)
        {
            SupportsAuditedSecretChannel = true,
        };
        FixedProcessRunner runner = CreateRunner(
            child,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock(cleanupDeadlineImmediately: true),
            processes);

        using ProcessExecutionResult result = runner.RunAsync(
            request,
            cancellation.Token).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Cancelled);
        Require(!result.ProcessMayBeAlive);
        Require(result.ExitDrainUncertain);
        Require(result.ProcessMayHaveRun);
        Require(request.Secret.All(static value => value == 0));
        byte[] pendingLease = child.PendingSecretLease ?? throw new InvalidOperationException();
        Require(pendingLease.AsSpan().SequenceEqual(secret));

        child.CompleteBlockedSecretWrite();
        Require(SpinWait.SpinUntil(
            () => pendingLease.All(static value => value == 0),
            TimeSpan.FromSeconds(2)));
        CryptographicOperations.ZeroMemory(secret);
    }

    private static void DelayedDescendantMustReachZero()
    {
        FakeChildProcess child = new([], [], exitInitially: true);
        FakeKillOnCloseJob job = new(
            assignSucceeded: true,
            accountingSequence: [2, 1, 0]);
        FixedProcessRunner runner = CreateRunner(
            child,
            job,
            new FakeProcessRunnerClock(accountingPollImmediately: true));

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Completed);
        Require(!result.ProcessMayBeAlive);
        Require(job.AccountingReadCount == 3);
        Require(job.CloseObservedAfterZero);
    }

    private static void ActiveProcessReadbackFailureIsUncertain()
    {
        FakeChildProcess child = new([], [], exitInitially: false);
        FakeKillOnCloseJob job = new(
            assignSucceeded: true,
            terminateSucceeded: true,
            closeSucceeded: true,
            accountingSequence: [1],
            repeatLastAccounting: true);
        FakeProcessRunnerClock clock = new(
            operationTimeoutImmediately: true,
            cleanupDeadlineImmediately: true,
            accountingPollImmediately: true);
        FixedProcessRunner runner = CreateRunner(child, job, clock);

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.TimedOut);
        Require(result.ProcessMayBeAlive);
        Require(job.TerminateCallCount >= 1);
        Require(job.CloseCallCount >= 1);
        Require(job.AccountingReadCount >= 1);
        Require(!job.CloseObservedAfterZero);
    }

    private static void TerminationFailureIsUncertain()
    {
        FakeChildProcess child = new([], [], exitInitially: false)
        {
            TerminateDirectSucceeds = false,
        };
        FakeKillOnCloseJob job = new(
            assignSucceeded: true,
            terminateSucceeded: false,
            signalExitOnTermination: false,
            accountingSequence: [1],
            repeatLastAccounting: true);
        FakeProcessRunnerClock clock = new(
            operationTimeoutImmediately: true,
            cleanupDeadlineImmediately: true,
            accountingPollImmediately: true);
        FixedProcessRunner runner = CreateRunner(child, job, clock);

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.TimedOut);
        Require(result.ProcessMayBeAlive);
        Require(result.ExitDrainUncertain);
        Require(result.ProcessMayHaveRun);
        Require(job.TerminateCallCount >= 1);
        Require(child.TerminateDirectCallCount >= 1);
    }

    private static void StderrIsNeverRetained()
    {
        const string secret = "raw-stderr-must-not-survive";
        FakeChildProcess child = new(
            Encoding.UTF8.GetBytes("{\"code\":\"safe\"}"),
            Encoding.UTF8.GetBytes(secret),
            exitInitially: true);
        FixedProcessRunner runner = CreateRunner(
            child,
            new FakeKillOnCloseJob(assignSucceeded: true),
            new FakeProcessRunnerClock());

        using ProcessExecutionResult result = runner.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Status == ProcessExecutionStatus.Completed);
        Require(!Encoding.UTF8.GetString(result.Stdout).Contains(secret, StringComparison.Ordinal));
        Require(!result.ToString()!.Contains(secret, StringComparison.Ordinal));
        string[] propertyNames = typeof(ProcessExecutionResult)
            .GetProperties(System.Reflection.BindingFlags.Instance |
                System.Reflection.BindingFlags.NonPublic |
                System.Reflection.BindingFlags.Public)
            .Select(static property => property.Name)
            .ToArray();
        Require(!propertyNames.Contains("Stderr", StringComparer.Ordinal));
    }

    private static void ProductionPreflightCollectorPureTests()
    {
        ProductionPreapprovalCollectorUsesOnlyFixedReadOnlyPrerequisites();
        ProductionPreflightCollectorBuildsExactSemanticEvidence();
        ProductionPreflightCollectorStopsAtEveryFirstFailure();
        ProductionPreflightCollectorRejectsGenericSourceEvidence();
        ProductionPreflightCollectorRejectsUntrustedProcessEnvelopes();
        ProductionPreflightCollectorRejectsPinDriftBeforeKeyCreation();
        ProductionPreflightCollectorZeroizesOnCancellation();
    }

    private static void ProductionPreapprovalCollectorUsesOnlyFixedReadOnlyPrerequisites()
    {
        CollectorFixture fixture = new();
        byte[] key = Enumerable.Range(97, 32).Select(static value => (byte)value).ToArray();
        FakePreflightSession session = fixture.CreateSession(key);
        ProductionPreapprovalEvidenceCollector collector = new(
            new FakePreflightSessionFactory(session),
            () => key);

        PreapprovalEvidenceCollectionResult result = collector.CollectAsync(
            fixture.ExpectedPinSetSha256,
            CancellationToken.None).GetAwaiter().GetResult();

        Require(result.Succeeded);
        Require(result.Reason == OperatorReason.Ok);
        Require(result.Evidence is not null);
        PreapprovalEvidence evidence = result.Evidence!;
        Require(evidence.PinSetSha256 == fixture.ExpectedPinSetSha256);
        Require(evidence.SourceCommit.Length == 40);
        Require(evidence.SourceTree.Length == 40);
        Require(evidence.ObserverSourceCommit.Length == 40);
        Require(evidence.ObserverSourceTree.Length == 40);
        Require(evidence.PreapprovalEvidenceSha256.Length == 64);
        Require(session.Calls.SequenceEqual(
        [
            PreflightProcessStep.RootAbsentStart,
            PreflightProcessStep.ReadinessFirst,
            PreflightProcessStep.ReadinessSecond,
            PreflightProcessStep.BaselineSnapshotFirst,
            PreflightProcessStep.BaselineSnapshotSecond,
            PreflightProcessStep.DiagnosticProbeFirst,
            PreflightProcessStep.DiagnosticProbeSecond,
            PreflightProcessStep.RootAbsentEnd,
        ]));
        Require(!session.Calls.Contains(PreflightProcessStep.OrdinaryAudioSmoke));
        Require(!session.Calls.Contains(PreflightProcessStep.OrdinarySnapshotBefore));
        Require(!session.Calls.Contains(PreflightProcessStep.OrdinarySnapshotAfter));
        Require(session.KeyChecks
            .Where(static check => check.Step is
                PreflightProcessStep.BaselineSnapshotFirst or
                PreflightProcessStep.BaselineSnapshotSecond)
            .All(static check => check.KeyLength == 32 && check.MatchedExpectedKey));
        Require(session.KeyChecks
            .Where(static check => check.Step is not
                PreflightProcessStep.BaselineSnapshotFirst and not
                PreflightProcessStep.BaselineSnapshotSecond)
            .All(static check => check.KeyLength == 0));
        Require(session.Disposed);
        Require(key.All(static value => value == 0));
        Require(fixture.FirstPinReference.All(static value => value == 0));
        Require(fixture.SecondPinReference.All(static value => value == 0));
    }

    private static void ProductionPreflightCollectorBuildsExactSemanticEvidence()
    {
        CollectorFixture fixture = new();
        byte[] key = Enumerable.Range(1, 32).Select(static value => (byte)value).ToArray();
        FakePreflightSession session = fixture.CreateSession(key);
        ProductionPreflightEvidenceCollector collector = new(
            new FakePreflightSessionFactory(session),
            () => key);

        RawPreflightCollectionResult result = collector.CollectAsync(
            fixture.ExpectedPinSetSha256,
            CancellationToken.None).GetAwaiter().GetResult();
        try
        {
            Require(result.Succeeded);
            Require(result.Reason == OperatorReason.Ok);
            Require(result.PrivacyDigestKey.SequenceEqual(key));
            Require(key.Any(static value => value != 0));
            Require(session.Disposed);
            Require(session.Calls.SequenceEqual(Enum.GetValues<PreflightProcessStep>()));
            Require(session.KeyChecks.All(static check => check.MatchedExpectedKey));

            HashSet<PreflightProcessStep> keyedSteps =
            [
                PreflightProcessStep.BaselineSnapshotFirst,
                PreflightProcessStep.BaselineSnapshotSecond,
                PreflightProcessStep.OrdinarySnapshotBefore,
                PreflightProcessStep.OrdinarySnapshotAfter,
            ];
            foreach (PreflightKeyCheck check in session.KeyChecks)
            {
                Require(check.KeyLength == (keyedSteps.Contains(check.Step) ? 32 : 0));
            }

            JsonElement request = result.CloneValidationRequest();
            ManifestV2.ValidatedPreflightV2 validated =
                ManifestV2.ValidatedPreflightV2.Parse(request);
            Require(validated.ApprovedPinSetSha256 == fixture.ExpectedPinSetSha256);
            JsonElement source = request.GetProperty("preflightEvidence")
                .GetProperty("sourceVerification");
            string[] sourceNames = source.EnumerateObject()
                .Select(static property => property.Name)
                .OrderBy(static name => name, StringComparer.Ordinal)
                .ToArray();
            Require(sourceNames.SequenceEqual(new[]
            {
                "liveHarnessSelftest",
                "protectedReceiptsSelftest",
                "schema",
            }));
            Require(!source.TryGetProperty("wvacCore", out _));
            Require(!source.TryGetProperty("wvacNative", out _));
            Require(!source.TryGetProperty("chappyObserver", out _));
            Require(fixture.FirstPinReference.All(static value => value == 0));
            Require(fixture.SecondPinReference.All(static value => value == 0));
        }
        finally
        {
            result.Dispose();
        }

        Require(key.All(static value => value == 0));
    }

    private static void ProductionPreflightCollectorStopsAtEveryFirstFailure()
    {
        PreflightProcessStep[] steps = Enum.GetValues<PreflightProcessStep>();
        for (int failureIndex = 0; failureIndex < steps.Length; failureIndex++)
        {
            CollectorFixture fixture = new();
            byte[] key = Enumerable.Range(33, 32).Select(static value => (byte)value).ToArray();
            FakePreflightSession session = fixture.CreateSession(
                key,
                failureStep: steps[failureIndex]);
            ProductionPreflightEvidenceCollector collector = new(
                new FakePreflightSessionFactory(session),
                () => key);

            using RawPreflightCollectionResult result = collector.CollectAsync(
                fixture.ExpectedPinSetSha256,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!result.Succeeded);
            Require(result.Reason == OperatorReason.ProcessRejected);
            Require(session.Disposed);
            Require(session.Calls.SequenceEqual(steps.Take(failureIndex + 1)));
            Require(key.All(static value => value == 0));
            Require(fixture.FirstPinReference.All(static value => value == 0));
            Require(fixture.SecondPinReference.All(static value => value == 0));
        }
    }

    private static void ProductionPreflightCollectorRejectsGenericSourceEvidence()
    {
        foreach (PreflightProcessStep genericStep in new[]
        {
            PreflightProcessStep.LiveAudioSelftest,
            PreflightProcessStep.ProtectedReceiptsSelftest,
        })
        {
            CollectorFixture fixture = new();
            fixture.SetJsonLine(genericStep, 0, StrictJson.ToElement(
                new Dictionary<string, object?>
                {
                    ["status"] = "test_summary",
                    ["passed"] = true,
                    ["stdoutSha256"] = Digest('a'),
                }));
            byte[] key = Enumerable.Repeat((byte)0x5a, 32).ToArray();
            FakePreflightSession session = fixture.CreateSession(key);
            ProductionPreflightEvidenceCollector collector = new(
                new FakePreflightSessionFactory(session),
                () => key);

            using RawPreflightCollectionResult result = collector.CollectAsync(
                fixture.ExpectedPinSetSha256,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!result.Succeeded);
            Require(result.Reason == OperatorReason.EvidenceGateFailed);
            int failureIndex = Array.IndexOf(
                Enum.GetValues<PreflightProcessStep>(),
                genericStep);
            Require(session.Calls.Count == failureIndex + 1);
            Require(session.Calls[^1] == genericStep);
            Require(!session.Calls.Contains(PreflightProcessStep.RootAbsentEnd));
            Require(key.All(static value => value == 0));
            Require(fixture.FirstPinReference.All(static value => value == 0));
            Require(fixture.SecondPinReference.All(static value => value == 0));
        }
    }

    private static void ProductionPreflightCollectorRejectsUntrustedProcessEnvelopes()
    {
        Func<FakeProcessDefinition, ProcessExecutionResult>[] corruptions =
        [
            definition => CompletedProcess(new FakeProcessDefinition(
                definition.ExitCode + 1,
                definition.Stdout)),
            definition => CompletedProcess(
                definition,
                stdoutBytes: definition.Stdout.LongLength + 1),
            definition => CompletedProcess(
                definition,
                stdoutSha256: Digest('f')),
            definition => CompletedProcess(
                definition,
                stderrBytes: 1,
                stderrSha256: Digest('e')),
            definition => CompletedProcess(definition, processMayBeAlive: true),
            definition => CompletedProcess(definition, exitDrainUncertain: true),
            definition => CompletedProcess(definition, processMayHaveRun: false),
        ];

        foreach (Func<FakeProcessDefinition, ProcessExecutionResult> corruption in corruptions)
        {
            CollectorFixture fixture = new();
            byte[] key = Enumerable.Repeat((byte)0x6b, 32).ToArray();
            FakePreflightSession session = fixture.CreateSession(
                key,
                resultOverride: (step, definition) =>
                    step == PreflightProcessStep.RootAbsentStart
                        ? corruption(definition)
                        : null);
            ProductionPreflightEvidenceCollector collector = new(
                new FakePreflightSessionFactory(session),
                () => key);

            using RawPreflightCollectionResult result = collector.CollectAsync(
                fixture.ExpectedPinSetSha256,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!result.Succeeded);
            Require(result.Reason == OperatorReason.EvidenceGateFailed);
            Require(session.Calls.SequenceEqual(
                new[] { PreflightProcessStep.RootAbsentStart }));
            Require(key.All(static value => value == 0));
            Require(fixture.FirstPinReference.All(static value => value == 0));
            Require(fixture.SecondPinReference.All(static value => value == 0));
        }
    }

    private static void ProductionPreflightCollectorRejectsPinDriftBeforeKeyCreation()
    {
        CollectorFixture fixture = new(secondPinSourceCommit: new string('9', 40));
        int keyCreationCount = 0;
        FakePreflightSession session = fixture.CreateSession(expectedKey: []);
        ProductionPreflightEvidenceCollector collector = new(
            new FakePreflightSessionFactory(session),
            () =>
            {
                keyCreationCount++;
                return RandomNumberGenerator.GetBytes(32);
            });

        using RawPreflightCollectionResult result = collector.CollectAsync(
            fixture.ExpectedPinSetSha256,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!result.Succeeded);
        Require(result.Reason == OperatorReason.PinGateFailed);
        Require(keyCreationCount == 0);
        Require(session.Calls.Count == 0);
        Require(session.Disposed);
        Require(fixture.FirstPinReference.All(static value => value == 0));
        Require(fixture.SecondPinReference.All(static value => value == 0));
    }

    private static void ProductionPreflightCollectorZeroizesOnCancellation()
    {
        CollectorFixture fixture = new();
        byte[] key = Enumerable.Repeat((byte)0x7c, 32).ToArray();
        using CancellationTokenSource cancellation = new();
        FakePreflightSession session = fixture.CreateSession(
            key,
            cancelAtStep: PreflightProcessStep.DiagnosticProbeFirst,
            cancellationSource: cancellation);
        ProductionPreflightEvidenceCollector collector = new(
            new FakePreflightSessionFactory(session),
            () => key);

        try
        {
            _ = collector.CollectAsync(
                fixture.ExpectedPinSetSha256,
                cancellation.Token).GetAwaiter().GetResult();
            throw new InvalidOperationException();
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
        }

        Require(session.Disposed);
        Require(session.Calls[^1] == PreflightProcessStep.DiagnosticProbeFirst);
        Require(!session.Calls.Contains(PreflightProcessStep.DiagnosticProbeSecond));
        Require(key.All(static value => value == 0));
        Require(fixture.FirstPinReference.All(static value => value == 0));
        Require(fixture.SecondPinReference.All(static value => value == 0));
    }

    private static void ReceiptAuthorityTests()
    {
        PreapprovalReadinessCreatesCanonicalSigningRequest();
        PreflightPinMismatchDoesNotInitializeReceipt();
        PreflightRequiresTrustedApprovalBeforeMutation();
        PreflightNeverCleansAuthenticatedActiveRun();
        SnapshotStatePrioritizesRequiredSecurityReadback();
        AdvanceAndStatusReplayJournalAndPin();
        SealedPassCleanupIsAdvanceOwnedAndCrashRecoverable();
        ConservativeFailureSafetyCombinesReceiptAndEphemeralState();
        ServiceFailuresDoNotExposeRawPrivateValues();
    }

    private static void PreapprovalReadinessCreatesCanonicalSigningRequest()
    {
        using TempReceiptScope scope = new();
        PreapprovalEvidence evidence = new(
            Digest('1')[..40],
            Digest('2')[..40],
            Digest('3')[..40],
            Digest('4')[..40],
            Digest('5'),
            TrialMatrix.CanonicalSha256,
            Digest('6'));
        ProofOperatorService service = new(
            scope.Facade,
            new UnavailablePreflightEvidenceCollector(),
            new RecordingWorkflowDriver(),
            SafeEphemeralReader(),
            preapprovalCollector: new FixedPreapprovalEvidenceCollector(evidence),
            createRunId: static () => TestRunId);
        OperatorPublicResult result = service.PreapprovalReadinessAsync(
            new PreapprovalReadinessRequest(evidence.PinSetSha256),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(result.Ok && result.GatePassed && !result.ForwardAllowed);
        OwnerApprovalSigningRequestV4 signingRequest = result.ApprovalSigningRequest ??
            throw new InvalidOperationException();
        Require(signingRequest.RunId == TestRunId);
        Require(signingRequest.PreapprovalEvidenceSha256 ==
            evidence.PreapprovalEvidenceSha256);
        Require(signingRequest.TargetScopeSha256 ==
            ManifestV2.ComputeTargetScope(TestRunId));
        Require(!Directory.Exists(scope.RootPath));

        ProofOperatorService invalidRunId = new(
            scope.Facade,
            new UnavailablePreflightEvidenceCollector(),
            new RecordingWorkflowDriver(),
            SafeEphemeralReader(),
            preapprovalCollector: new FixedPreapprovalEvidenceCollector(evidence),
            createRunId: static () => "E5075E8B-E606-4F56-9C92-1D879CF36910");
        OperatorPublicResult rejected = invalidRunId.PreapprovalReadinessAsync(
            new PreapprovalReadinessRequest(evidence.PinSetSha256),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!rejected.Ok && rejected.Reason == "internal_failure");
        Require(rejected.ApprovalSigningRequest is null);
        Require(!Directory.Exists(scope.RootPath));
    }

    private static void PreflightRequiresTrustedApprovalBeforeMutation()
    {
        using TempReceiptScope scope = new();
        JsonElement validationRequest = ValidPreflightValidationRequest(out string approvedPin);
        byte[] key = Enumerable.Repeat((byte)0x2a, 32).ToArray();
        FakeRawPreflightCollector collector = new(validationRequest, key);
        ProofOperatorService service = new(
            scope.Facade,
            collector,
            new RecordingWorkflowDriver(),
            SafeEphemeralReader(),
            UnavailableApprovalAuthority.Instance);

        OperatorPublicResult result = service.PreflightAsync(
            TestPreflightRequest(approvedPin),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!result.Ok && !result.GatePassed && !result.ForwardAllowed);
        Require(result.State == "approval_required");
        Require(result.Reason == "approval_required");
        Require(!result.SystemMutated);
        Require(!Directory.Exists(scope.RootPath));
        Require(collector.CallCount == 1);
        Require(collector.KeyReference.All(static value => value == 0));
    }

    private static void PreflightPinMismatchDoesNotInitializeReceipt()
    {
        using TempReceiptScope scope = new();
        JsonElement validationRequest = ValidPreflightValidationRequest(out string approvedPin);
        string wrongPin = DifferentDigest(approvedPin);
        byte[] key = Enumerable.Range(1, 32).Select(static value => (byte)value).ToArray();
        FakeRawPreflightCollector collector = new(validationRequest, key);
        ProofOperatorService service = new(
            scope.Facade,
            collector,
            new RecordingWorkflowDriver(),
            SafeEphemeralReader());

        OperatorPublicResult result = service.PreflightAsync(
            TestPreflightRequest(wrongPin),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!result.Ok);
        Require(!result.GatePassed);
        Require(!result.ForwardAllowed);
        Require(result.Reason == "pin_gate_failed");
        Require(result.State == "pin_gate_failed");
        Require(!result.SystemMutated);
        Require(!Directory.Exists(scope.RootPath));
        Require(collector.CallCount == 1);
        Require(collector.KeyReference.All(static value => value == 0));
    }

    private static void PreflightRecoversOrCleansIncompleteInitializationExactlyOnce()
    {
        JsonElement validationRequest = ValidPreflightValidationRequest(out string approvedPin);

        using (TempReceiptScope recoverable = new())
        {
            ManifestV2.ValidatedPreflightV2 validated =
                recoverable.Facade.ValidatePreflightV2(validationRequest);
            byte[] persistedKey = Enumerable.Range(1, 32)
                .Select(static value => (byte)value)
                .ToArray();
            byte[] expectedPersistedKey = persistedKey.ToArray();
            byte[] collectorKey = Enumerable.Range(65, 32)
                .Select(static value => (byte)value)
                .ToArray();
            try
            {
                recoverable.Store.AssetCrashPoint = AtomicAssetCrashPoint.AfterAtomicRename;
                ExpectReceiptReason(
                    () => recoverable.Facade.InitializeV2(
                        validated, persistedKey, ActivatedApproval(validated)),
                    Wvac.ProtectedReceipts.Reason.StorageFailure);
                string runPath = Directory.GetDirectories(recoverable.RootPath).Single();
                string incompleteRunId = Path.GetFileName(runPath);
                Require(persistedKey.AsSpan().SequenceEqual(expectedPersistedKey));

                FakeRawPreflightCollector collector = new(validationRequest, collectorKey);
                ProofOperatorService service = new(
                    recoverable.Facade,
                    collector,
                    new RecordingWorkflowDriver(),
                    SafeEphemeralReader(),
                    TrustedSelfTestApprovalAuthority.Instance);
                OperatorPublicResult result = service.PreflightAsync(
                    TestPreflightRequest(approvedPin),
                    CancellationToken.None).GetAwaiter().GetResult();

                Require(result.Ok && result.GatePassed && result.ForwardAllowed);
                Require(collector.CallCount == 1);
                Require(collector.KeyReference.All(static value => value == 0));
                RecoverySnapshot recovered = recoverable.Facade.Verify();
                Require(recovered.RunId == incompleteRunId);
                Require(Directory.GetDirectories(recoverable.RootPath).Single() == runPath);
                byte[] readback = recoverable.Facade.ReadDigestKey();
                try
                {
                    Require(readback.AsSpan().SequenceEqual(expectedPersistedKey));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(readback);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(persistedKey);
                CryptographicOperations.ZeroMemory(expectedPersistedKey);
                CryptographicOperations.ZeroMemory(collectorKey);
            }
        }

        using (TempReceiptScope unrecoverable = new())
        {
            ManifestV2.ValidatedPreflightV2 validated =
                unrecoverable.Facade.ValidatePreflightV2(validationRequest);
            byte[] persistedKey = Enumerable.Repeat((byte)0x44, 32).ToArray();
            byte[] collectorKey = Enumerable.Repeat((byte)0x55, 32).ToArray();
            try
            {
                unrecoverable.Store.AssetCrashPoint = AtomicAssetCrashPoint.BeforeTempCreate;
                ExpectReceiptReason(
                    () => unrecoverable.Facade.InitializeV2(
                        validated, persistedKey, ActivatedApproval(validated)),
                    Wvac.ProtectedReceipts.Reason.StorageFailure);
                FakeRawPreflightCollector collector = new(validationRequest, collectorKey);
                ProofOperatorService service = new(
                    unrecoverable.Facade,
                    collector,
                    new RecordingWorkflowDriver(),
                    SafeEphemeralReader(),
                    TrustedSelfTestApprovalAuthority.Instance);
                OperatorPublicResult result = service.PreflightAsync(
                    TestPreflightRequest(approvedPin),
                    CancellationToken.None).GetAwaiter().GetResult();

                Require(!result.Ok && !result.GatePassed && !result.ForwardAllowed);
                Require(result.State == "state_unavailable");
                Require(collector.CallCount == 1);
                Require(collector.KeyReference.All(static value => value == 0));
                Require(!Directory.Exists(unrecoverable.RootPath));
                Require(!Directory.Exists(unrecoverable.RootPath + ".init-cleanup-v2"));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(persistedKey);
                CryptographicOperations.ZeroMemory(collectorKey);
            }
        }

        using (TempReceiptScope cleanupPending = new())
        {
            ManifestV2.ValidatedPreflightV2 validated =
                cleanupPending.Facade.ValidatePreflightV2(validationRequest);
            byte[] persistedKey = Enumerable.Repeat((byte)0x66, 32).ToArray();
            byte[] collectorKey = Enumerable.Repeat((byte)0x77, 32).ToArray();
            try
            {
                cleanupPending.Store.AssetCrashPoint = AtomicAssetCrashPoint.BeforeTempCreate;
                ExpectReceiptReason(
                    () => cleanupPending.Facade.InitializeV2(
                        validated, persistedKey, ActivatedApproval(validated)),
                    Wvac.ProtectedReceipts.Reason.StorageFailure);
                cleanupPending.Store.IncompleteInitializationCleanupCrashPoint =
                    IncompleteInitializationCleanupCrashPoint.AfterRootTombstoneRename;
                ExpectReceiptReason(
                    () => cleanupPending.Facade.CleanupIncompleteInitialization(),
                    Wvac.ProtectedReceipts.Reason.StorageFailure);
                Require(!Directory.Exists(cleanupPending.RootPath));
                Require(Directory.Exists(cleanupPending.RootPath + ".init-cleanup-v2"));

                FakeRawPreflightCollector collector = new(validationRequest, collectorKey);
                ProofOperatorService service = new(
                    cleanupPending.Facade,
                    collector,
                    new RecordingWorkflowDriver(),
                    SafeEphemeralReader(),
                    TrustedSelfTestApprovalAuthority.Instance);
                OperatorPublicResult result = service.PreflightAsync(
                    TestPreflightRequest(approvedPin),
                    CancellationToken.None).GetAwaiter().GetResult();

                Require(!result.Ok && !result.GatePassed && !result.ForwardAllowed);
                Require(collector.CallCount == 1);
                Require(collector.KeyReference.All(static value => value == 0));
                Require(!Directory.Exists(cleanupPending.RootPath));
                Require(!Directory.Exists(cleanupPending.RootPath + ".init-cleanup-v2"));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(persistedKey);
                CryptographicOperations.ZeroMemory(collectorKey);
            }
        }
    }

    private static void PreflightNeverCleansAuthenticatedActiveRun()
    {
        using TempReceiptScope scope = new();
        JsonElement validationRequest = ValidPreflightValidationRequest(out string approvedPin);
        ManifestV2.ValidatedPreflightV2 validated =
            scope.Facade.ValidatePreflightV2(validationRequest);
        byte[] persistedKey = Enumerable.Repeat((byte)0x21, 32).ToArray();
        byte[] collectorKey = Enumerable.Repeat((byte)0x32, 32).ToArray();
        try
        {
            RecoverySnapshot existing = scope.Facade.InitializeV2(
                validated, persistedKey, ActivatedApproval(validated));
            FakeRawPreflightCollector collector = new(validationRequest, collectorKey);
            ProofOperatorService service = new(
                scope.Facade,
                collector,
                new RecordingWorkflowDriver(),
                SafeEphemeralReader());
            OperatorPublicResult result = service.PreflightAsync(
                TestPreflightRequest(approvedPin),
                CancellationToken.None).GetAwaiter().GetResult();

            Require(!result.Ok && !result.GatePassed && !result.ForwardAllowed);
            Require(result.Reason == "state_unavailable");
            Require(collector.CallCount == 0);
            Require(collector.KeyReference.Any(static value => value != 0));
            RecoverySnapshot unchanged = scope.Facade.Verify();
            Require(unchanged.RunId == existing.RunId);
            Require(Directory.Exists(scope.RootPath));
            Require(!Directory.Exists(scope.RootPath + ".init-cleanup-v2"));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(persistedKey);
            CryptographicOperations.ZeroMemory(collectorKey);
        }
    }

    private static void SnapshotStatePrioritizesRequiredSecurityReadback()
    {
        using TempReceiptScope scope = new();
        InitializeReceipt(scope, out _);
        RecoverySnapshot baseline = scope.Facade.Verify();
        RecoverySnapshot bothPending = baseline with
        {
            RequiredSecurityReadback = "testsigning-restored",
            RequiredSecurityReadbacks = new[] { "testsigning-restored" },
            PendingRollbackInverse = "remove-test-certificate",
            PendingRollbackOrder = new[] { "remove-test-certificate" },
        };
        Require(ProofOperatorService.SnapshotState(bothPending) ==
            "security_readback_required");
        RecoverySnapshot rollbackOnly = bothPending with
        {
            RequiredSecurityReadback = null,
            RequiredSecurityReadbacks = Array.Empty<string>(),
        };
        Require(ProofOperatorService.SnapshotState(rollbackOnly) == "rollback_required");
    }

    private static void AdvanceAndStatusReplayJournalAndPin()
    {
        using TempReceiptScope scope = new();
        JsonElement validationRequest = ValidPreflightValidationRequest(out string approvedPin);
        byte[] key = RandomNumberGenerator.GetBytes(32);
        FakeRawPreflightCollector collector = new(validationRequest, key);
        RecordingWorkflowDriver noMutationDriver = new();
        ProofOperatorService initializeService = new(
            scope.Facade,
            collector,
            noMutationDriver,
            SafeEphemeralReader(),
            TrustedSelfTestApprovalAuthority.Instance);
        OperatorPublicResult initialized = initializeService.PreflightAsync(
            TestPreflightRequest(approvedPin),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(initialized.Ok);
        Require(initialized.GatePassed);
        Require(initialized.ForwardAllowed);
        Require(!initialized.RestorationRequired);
        Require(collector.KeyReference.All(static value => value == 0));

        string wrongPin = DifferentDigest(approvedPin);
        OperatorPublicResult wrongAdvance = initializeService.AdvanceAsync(
            new AdvanceRequest(wrongPin),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!wrongAdvance.Ok);
        Require(!wrongAdvance.GatePassed);
        Require(wrongAdvance.Reason == "binding_mismatch");
        Require(noMutationDriver.CallCount == 0);

        OperatorPublicResult wrongStatus = initializeService.StatusAsync(
            new StatusRequest(wrongPin),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!wrongStatus.Ok);
        Require(!wrongStatus.GatePassed);
        Require(wrongStatus.Reason == "binding_mismatch");

        RecordingWorkflowDriver abortingDriver = new((authority, snapshot) =>
        {
            Require(snapshot.ForwardAllowed);
            Require(!snapshot.RestorationRequired);
            _ = authority.Append("abort", AbortPayload("operator-stop"));
            return new WorkflowStepResult(
                Succeeded: false,
                OperatorReason.MutationNotImplemented);
        });
        ProofOperatorService abortingService = new(
            scope.Facade,
            new UnavailablePreflightEvidenceCollector(),
            abortingDriver,
            SafeEphemeralReader());
        OperatorPublicResult advanced = abortingService.AdvanceAsync(
            new AdvanceRequest(approvedPin),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!advanced.Ok);
        Require(advanced.GatePassed);
        Require(!advanced.ForwardAllowed);
        Require(advanced.RestorationRequired);
        Require(advanced.State == "aborted");
        Require(advanced.Reason == "mutation_not_implemented");
        Require(abortingDriver.CallCount == 1);

        OperatorPublicResult status = abortingService.StatusAsync(
            new StatusRequest(approvedPin),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(status.Ok);
        Require(status.GatePassed);
        Require(!status.ForwardAllowed);
        Require(status.RestorationRequired);
        Require(status.State == "aborted");

        RecordingWorkflowDriver restorationDriver = new((_, snapshot) =>
        {
            Require(!snapshot.ForwardAllowed);
            Require(snapshot.RestorationRequired);
            Require(snapshot.Aborted);
            return new WorkflowStepResult(
                Succeeded: false,
                OperatorReason.MutationNotImplemented);
        });
        ProofOperatorService restorationService = new(
            scope.Facade,
            new UnavailablePreflightEvidenceCollector(),
            restorationDriver,
            SafeEphemeralReader());
        OperatorPublicResult routed = restorationService.AdvanceAsync(
            new AdvanceRequest(approvedPin),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!routed.Ok);
        Require(routed.GatePassed);
        Require(!routed.ForwardAllowed);
        Require(routed.RestorationRequired);
        Require(restorationDriver.CallCount == 1);
    }

    private static void ConservativeFailureSafetyCombinesReceiptAndEphemeralState()
    {
        using (TempReceiptScope absent = new())
        {
            ProofOperatorService safeAbsent = new(
                absent.Facade,
                new UnavailablePreflightEvidenceCollector(),
                new RecordingWorkflowDriver(),
                SafeEphemeralReader());
            FailureSafetyState safe = safeAbsent.ReadFailureSafetyState();
            Require(safe.ReadSucceeded);
            Require(!safe.ActiveRun);
            Require(!safe.MutationMayHaveOccurred);
            Require(!safe.ProcessMayBeAlive);
            Require(!safe.RestorationRequiredConservatively);

            ProofOperatorService unknownEphemeral = new(
                absent.Facade,
                new UnavailablePreflightEvidenceCollector(),
                new RecordingWorkflowDriver(),
                new FakeEphemeralProcessSafetyReader(EphemeralProcessSafetyState.Unknown));
            FailureSafetyState unknown = unknownEphemeral.ReadFailureSafetyState();
            Require(!unknown.ReadSucceeded);
            Require(unknown.MutationMayHaveOccurred);
            Require(unknown.ProcessMayBeAlive);
            Require(unknown.RestorationRequiredConservatively);
        }

        using TempReceiptScope active = new();
        InitializeReceipt(active, out string approvedPin);
        ProofOperatorService activeService = new(
            active.Facade,
            new UnavailablePreflightEvidenceCollector(),
            new RecordingWorkflowDriver(),
            SafeEphemeralReader());
        FailureSafetyState activeSafety = activeService.ReadFailureSafetyState();
        Require(activeSafety.ReadSucceeded);
        Require(activeSafety.ActiveRun);
        Require(activeSafety.RestorationRequiredConservatively);

        RecordingWorkflowDriver apparentlySuccessful = new(static (_, _) =>
            new WorkflowStepResult(
                Succeeded: true,
                OperatorReason.Ok,
                ProductionProofAdvanceStop.StepBoundary));
        ProofOperatorService unresolvedProcessService = new(
            active.Facade,
            new UnavailablePreflightEvidenceCollector(),
            apparentlySuccessful,
            new FakeEphemeralProcessSafetyReader(new EphemeralProcessSafetyState(
                ReadSucceeded: true,
                MutationMayHaveOccurred: false,
                ProcessMayBeAlive: true)));
        OperatorPublicResult unsafeStatus = unresolvedProcessService.StatusAsync(
            new StatusRequest(approvedPin),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!unsafeStatus.Ok && !unsafeStatus.ForwardAllowed);
        Require(unsafeStatus.RestorationRequired);
        Require(unsafeStatus.Reason == "state_unavailable");
        OperatorPublicResult unsafeAdvance = unresolvedProcessService.AdvanceAsync(
            new AdvanceRequest(approvedPin),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!unsafeAdvance.Ok && !unsafeAdvance.ForwardAllowed);
        Require(unsafeAdvance.RestorationRequired);
        Require(unsafeAdvance.Reason == "state_unavailable");
        Require(apparentlySuccessful.CallCount == 1);

        string unexpected = Path.Combine(active.RootPath, "unexpected.private");
        File.WriteAllText(unexpected, "private-value", new UTF8Encoding(false));
        FailureSafetyState damaged = activeService.ReadFailureSafetyState();
        Require(!damaged.ReadSucceeded);
        Require(damaged.ActiveRun);
        Require(damaged.MutationMayHaveOccurred);
        Require(damaged.RestorationRequiredConservatively);

        OperatorPublicResult failure = activeService.StatusAsync(
            new StatusRequest(approvedPin),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(!failure.Ok);
        Require(failure.RestorationRequired);
        Require(failure.SystemMutated);
        Require(!JsonSerializer.Serialize(failure.ToJson())
            .Contains("private-value", StringComparison.Ordinal));
    }

    private static void SealedPassCleanupIsAdvanceOwnedAndCrashRecoverable()
    {
        using (Wvac.ProtectedReceipts.SelfTests.SuccessfulSealedStoreScope scope =
               Wvac.ProtectedReceipts.SelfTests
                   .CreateSuccessfulSealedStoreForOperatorSelfTest())
        {
            PrivacySafeFinalEvidence evidence = scope.Facade.ReadPrivacySafeFinalEvidence();
            RecordingWorkflowDriver driver = new();
            ProofOperatorService service = new(
                scope.Facade,
                new UnavailablePreflightEvidenceCollector(),
                driver,
                SafeEphemeralReader());

            OperatorPublicResult pending = service.StatusAsync(
                new StatusRequest(evidence.ApprovedPinSetSha256),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!pending.Ok && pending.GatePassed && !pending.ForwardAllowed);
            Require(!pending.RestorationRequired && !pending.SystemMutated);
            Require(pending.State == "cleanup_required");
            Require(Directory.Exists(scope.RootPath));
            Require(driver.CallCount == 0);

            OperatorPublicResult completed = service.AdvanceAsync(
                new AdvanceRequest(evidence.ApprovedPinSetSha256),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(completed.Ok && completed.GatePassed && !completed.ForwardAllowed);
            Require(!completed.RestorationRequired && !completed.SystemMutated);
            Require(completed.State == "cleanup_complete");
            Require(!Directory.Exists(scope.RootPath));
            ExpectReceiptReason(
                () => scope.Facade.ReadPrivacySafeFinalEvidence(),
                Wvac.ProtectedReceipts.Reason.RunNotFound);
            Require(driver.CallCount == 0);

            OperatorPublicResult repeatedStatus = service.StatusAsync(
                new StatusRequest(evidence.ApprovedPinSetSha256),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!repeatedStatus.Ok && repeatedStatus.State == "not_found");
            Require(repeatedStatus.Reason == "preflight_required");
            OperatorPublicResult repeatedAdvance = service.AdvanceAsync(
                new AdvanceRequest(evidence.ApprovedPinSetSha256),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!repeatedAdvance.Ok &&
                repeatedAdvance.State == "preflight_required");
            Require(repeatedAdvance.Reason == "preflight_required");
        }

        using (Wvac.ProtectedReceipts.SelfTests.SuccessfulSealedStoreScope crash =
               Wvac.ProtectedReceipts.SelfTests
                   .CreateSuccessfulSealedStoreForOperatorSelfTest())
        {
            PrivacySafeFinalEvidence evidence = crash.Facade.ReadPrivacySafeFinalEvidence();
            crash.Store.CleanupCrashPoint =
                SealedCleanupCrashPoint.AfterRootTombstoneRename;
            ProofOperatorService service = new(
                crash.Facade,
                new UnavailablePreflightEvidenceCollector(),
                new RecordingWorkflowDriver(),
                SafeEphemeralReader());
            OperatorPublicResult failed = service.AdvanceAsync(
                new AdvanceRequest(evidence.ApprovedPinSetSha256),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!failed.Ok && !failed.ForwardAllowed);
            Require(failed.RestorationRequired && failed.SystemMutated);
            Require(!Directory.Exists(crash.RootPath));
            string tombstone = crash.RootPath + ".cleanup-v2";
            Require(Directory.Exists(tombstone));

            OperatorPublicResult readOnly = service.StatusAsync(
                new StatusRequest(evidence.ApprovedPinSetSha256),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(!readOnly.Ok && readOnly.State == "state_unavailable");
            Require(Directory.Exists(tombstone));

            OperatorPublicResult resumed = service.AdvanceAsync(
                new AdvanceRequest(evidence.ApprovedPinSetSha256),
                CancellationToken.None).GetAwaiter().GetResult();
            Require(resumed.Ok && resumed.State == "cleanup_complete");
            Require(!Directory.Exists(tombstone));
            ExpectReceiptReason(
                () => crash.Facade.ReadPrivacySafeFinalEvidence(),
                Wvac.ProtectedReceipts.Reason.RunNotFound);
        }
    }

    private static void ServiceFailuresDoNotExposeRawPrivateValues()
    {
        using TempReceiptScope scope = new();
        InitializeReceipt(scope, out string approvedPin);
        const string secret = @"C:\private\raw-endpoint-id\DO-NOT-PRINT";
        ProofOperatorService service = new(
            scope.Facade,
            new UnavailablePreflightEvidenceCollector(),
            new ThrowingWorkflowDriver(secret),
            SafeEphemeralReader());
        byte[] request = ExactRequestBytes(OperatorContract.AdvanceRequestSchema, approvedPin);
        using MemoryStream input = new(request, writable: false);
        using MemoryStream output = new();
        int exit = CommandLineHost.RunAsync(
            ["advance", "--request-stdin"],
            input,
            output,
            service,
            static () => false,
            requireWindows: false,
            CancellationToken.None).GetAwaiter().GetResult();
        Require(exit == 4);
        string publicLine = Encoding.UTF8.GetString(output.ToArray());
        Require(!publicLine.Contains(secret, StringComparison.Ordinal));
        Require(!publicLine.Contains("raw-endpoint-id", StringComparison.OrdinalIgnoreCase));
        Require(publicLine.Count(static character => character == '\n') == 1);
        using JsonDocument document = JsonDocument.Parse(publicLine);
        Require(document.RootElement.GetProperty("code").GetString() ==
            "WVAC_PROOF_OPERATOR_V2");
        Require(document.RootElement.GetProperty("restorationRequired").GetBoolean());
        Require(document.RootElement.GetProperty("reason").GetString() == "internal_failure");
    }

    private static void InitializeReceipt(
        TempReceiptScope scope,
        out string approvedPin,
        byte[]? inf = null,
        byte[]? sys = null,
        byte[]? cat = null)
    {
        JsonElement validationRequest = ValidPreflightValidationRequest(
            out approvedPin,
            inf,
            sys,
            cat);
        byte[] key = RandomNumberGenerator.GetBytes(32);
        FakeRawPreflightCollector collector = new(validationRequest, key);
        ProofOperatorService service = new(
            scope.Facade,
            collector,
            new RecordingWorkflowDriver(),
            SafeEphemeralReader(),
            TrustedSelfTestApprovalAuthority.Instance);
        OperatorPublicResult initialized = service.PreflightAsync(
            TestPreflightRequest(approvedPin),
            CancellationToken.None).GetAwaiter().GetResult();
        Require(initialized.Ok);
        Require(collector.KeyReference.All(static value => value == 0));
    }

    private static JsonElement ValidPreflightValidationRequest(
        out string approvedPin,
        byte[]? inf = null,
        byte[]? sys = null,
        byte[]? cat = null)
    {
        IReadOnlyDictionary<string, string>? package = inf is null && sys is null && cat is null
            ? null
            : inf is not null && sys is not null && cat is not null
                ? new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["inf"] = StrictJson.Sha256Hex(inf),
                    ["sys"] = StrictJson.Sha256Hex(sys),
                    ["cat"] = StrictJson.Sha256Hex(cat),
                }
                : throw new InvalidOperationException();
        ManifestInput fixture = Wvac.ProtectedReceipts.SelfTests.TestManifestInput(
            packageSha256: package);
        approvedPin = fixture.ApprovedPinSetSha256;
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_PROTECTED_PREFLIGHT_VALIDATION_REQUEST_V2",
            ["approvedPinSetSha256"] = fixture.ApprovedPinSetSha256,
            ["preflightEvidence"] = fixture.PreflightEvidence,
        });
    }

    private static JsonElement AbortPayload(string reason) => StrictJson.ToElement(
        new Dictionary<string, object?>
        {
            ["reasonCode"] = reason,
            ["evidenceSha256"] = StrictJson.Sha256Hex(
                Encoding.UTF8.GetBytes($"abort-{reason}")),
        });

    private static IEphemeralProcessSafetyReader SafeEphemeralReader() =>
        new FakeEphemeralProcessSafetyReader(new EphemeralProcessSafetyState(
            ReadSucceeded: true,
            MutationMayHaveOccurred: false,
            ProcessMayBeAlive: false));

    private static PreflightRequest TestPreflightRequest(string expectedPinSetSha256) =>
        new(expectedPinSetSha256, JsonBytes(SyntheticOwnerGrantEnvelope()));

    private static string DifferentDigest(string value) =>
        value[0] == 'f' ? Digest('e') : Digest('f');

    private static FixedProcessRunner CreateRunner(
        FakeChildProcess child,
        FakeKillOnCloseJob job,
        FakeProcessRunnerClock clock,
        FakeProcessFactory? processFactory = null,
        bool bindingTrusted = true,
        IResumeCancellationSeam? resumeSeam = null,
        FakeBindingLease? bindingLease = null) => new(
            new SafeLocationResolver(),
            new FakeBindingVerifier(bindingTrusted, bindingLease),
            processFactory ?? new FakeProcessFactory(child),
            new FakeKillOnCloseJobFactory(job),
            clock,
            resumeSeam);

    private static FixedProcessRequest CreateStdinTestRequest()
    {
        byte[] secret = Enumerable.Range(1, 32).Select(static value => (byte)value).ToArray();
        try
        {
            return FixedProcessCatalog.Create(
                FixedProcessOperation.NativeSmokeRoundTrip,
                secret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    private static byte[] JsonBytes<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value);

    private static ProcessExecutionResult CompletedProcess(
        FakeProcessDefinition definition,
        long? stdoutBytes = null,
        string? stdoutSha256 = null,
        long stderrBytes = 0,
        string? stderrSha256 = null,
        bool processMayBeAlive = false,
        bool exitDrainUncertain = false,
        bool processMayHaveRun = true)
    {
        byte[] stdout = definition.Stdout.ToArray();
        return new ProcessExecutionResult(
            ProcessExecutionStatus.Completed,
            definition.ExitCode,
            stdout,
            stdoutBytes ?? stdout.LongLength,
            stdoutSha256 ?? StrictJson.Sha256Hex(stdout),
            stderrBytes,
            stderrSha256 ?? StrictJson.Sha256Hex([]),
            processMayBeAlive,
            exitDrainUncertain,
            processMayHaveRun);
    }

    private static byte[] ExactRequestBytes(string schema, string expectedPinSetSha256)
    {
        Dictionary<string, object?> request = new()
        {
            ["schema"] = schema,
            ["expectedPinSetSha256"] = expectedPinSetSha256,
        };
        if (string.Equals(schema, OperatorContract.PreflightRequestSchema, StringComparison.Ordinal))
        {
            request["ownerGrantEnvelope"] = SyntheticOwnerGrantEnvelope();
        }
        return JsonBytes(request);
    }

    private static void ExpectExtraRejected<T>(
        string schema,
        string propertyName,
        object? propertyValue,
        Func<byte[], T> parse)
    {
        Dictionary<string, object?> value = new()
        {
            ["schema"] = schema,
            ["expectedPinSetSha256"] = Digest('a'),
            [propertyName] = propertyValue,
        };
        if (string.Equals(schema, OperatorContract.PreflightRequestSchema, StringComparison.Ordinal))
        {
            value["ownerGrantEnvelope"] = SyntheticOwnerGrantEnvelope();
        }
        byte[] request = JsonBytes(value);
        ExpectReason(() => _ = parse(request), OperatorReason.InvalidRequest);
    }

    private static Dictionary<string, object?> SyntheticOwnerGrantEnvelope() => new()
    {
        ["schema"] = DetachedOwnerGrantVerifierV4.EnvelopeSchema,
        ["grant"] = new Dictionary<string, object?>
        {
            ["schema"] = DetachedOwnerGrantVerifierV4.GrantSchema,
            ["scope"] = DetachedOwnerGrantVerifierV4.Scope,
            ["trustRootId"] = "11111111-1111-4111-8111-111111111111",
            ["grantId"] = "22222222-2222-4222-8222-222222222222",
            ["runId"] = TestRunId,
            ["issuedAtUtc"] = "2026-08-30T00:00:00Z",
            ["expiresAtUtc"] = "2026-08-30T00:30:00Z",
            ["maxRuns"] = 1,
            ["sourceCommit"] = Digest('1')[..40],
            ["sourceTree"] = Digest('2')[..40],
            ["observerSourceCommit"] = Digest('3')[..40],
            ["observerSourceTree"] = Digest('4')[..40],
            ["pinSetSha256"] = Digest('5'),
            ["preapprovalEvidenceSha256"] = Digest('6'),
            ["proofOperationsSha256"] = TrialMatrix.CanonicalSha256,
            ["targetScopeSha256"] = ManifestV2.ComputeTargetScope(TestRunId),
        },
        ["signatureAlgorithm"] = DetachedOwnerGrantVerifierV4.SignatureAlgorithm,
        ["verificationKeyIdSha256"] = Digest('7'),
        ["signatureBase64"] = Convert.ToBase64String(new byte[64]),
    };

    private static string Digest(char value) => new(value, 64);

    private static void ExpectReason(Action action, OperatorReason expected)
    {
        try
        {
            action();
            throw new InvalidOperationException();
        }
        catch (OperatorException exception) when (exception.Reason == expected)
        {
        }
    }

    private static void ExpectReceiptReason(
        Action action,
        Wvac.ProtectedReceipts.Reason expected)
    {
        try
        {
            action();
            throw new InvalidOperationException();
        }
        catch (ReceiptException exception) when (exception.Reason == expected)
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

    private sealed class ThrowingProofOperator(string secret) : IProofOperator
    {
        public FailureSafetyState ReadFailureSafetyState() => new(
            ReadSucceeded: true,
            ActiveRun: true,
            MutationMayHaveOccurred: false,
            ProcessMayBeAlive: false);

        public ValueTask<OperatorPublicResult> PreapprovalReadinessAsync(
            PreapprovalReadinessRequest request,
            CancellationToken cancellationToken) => throw new InvalidOperationException(secret);

        public ValueTask<OperatorPublicResult> PreflightAsync(
            PreflightRequest request,
            CancellationToken cancellationToken) => throw new InvalidOperationException(secret);

        public ValueTask<OperatorPublicResult> AdvanceAsync(
            AdvanceRequest request,
            CancellationToken cancellationToken) => throw new InvalidOperationException(secret);

        public ValueTask<OperatorPublicResult> StatusAsync(
            StatusRequest request,
            CancellationToken cancellationToken) => throw new InvalidOperationException(secret);
    }

    private sealed class FixedPreapprovalProofOperator(
        PreapprovalEvidence evidence) : IProofOperator
    {
        public FailureSafetyState ReadFailureSafetyState() => new(
            ReadSucceeded: true,
            ActiveRun: false,
            MutationMayHaveOccurred: false,
            ProcessMayBeAlive: false);

        public ValueTask<OperatorPublicResult> PreapprovalReadinessAsync(
            PreapprovalReadinessRequest request,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(new OperatorPublicResult(
                OperatorContract.PublicCode,
                "preapproval-readiness",
                Ok: true,
                GatePassed: true,
                ForwardAllowed: false,
                RestorationRequired: false,
                State: "preapproval_ready",
                Reason: "ok",
                SystemMutated: false,
                evidence,
                OwnerApprovalSigningRequestV4.Create(evidence, TestRunId)));
        }

        public ValueTask<OperatorPublicResult> PreflightAsync(
            PreflightRequest request,
            CancellationToken cancellationToken) => throw new InvalidOperationException();

        public ValueTask<OperatorPublicResult> AdvanceAsync(
            AdvanceRequest request,
            CancellationToken cancellationToken) => throw new InvalidOperationException();

        public ValueTask<OperatorPublicResult> StatusAsync(
            StatusRequest request,
            CancellationToken cancellationToken) => throw new InvalidOperationException();
    }

    private sealed class FixedPreapprovalEvidenceCollector(
        PreapprovalEvidence evidence) : IPreapprovalEvidenceCollector
    {
        public ValueTask<PreapprovalEvidenceCollectionResult> CollectAsync(
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(string.Equals(
                    expectedPinSetSha256,
                    evidence.PinSetSha256,
                    StringComparison.Ordinal)
                ? PreapprovalEvidenceCollectionResult.Success(evidence)
                : PreapprovalEvidenceCollectionResult.Unavailable(
                    OperatorReason.PinGateFailed));
        }
    }

    private sealed class DisallowedEnvironmentResolver : IFixedProcessLocationResolver
    {
        public FixedProcessLocation Resolve(
            FixedProcessOperation operation,
            FixedExecutable executable) => new(
            @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            @"C:\dev\fukamin\development\windows-virtual-audio-cable",
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["SECRET_NOT_ALLOWED"] = "not-safe",
            });
    }

    private sealed class SafeLocationResolver : IFixedProcessLocationResolver
    {
        public FixedProcessLocation Resolve(
            FixedProcessOperation operation,
            FixedExecutable executable) => new(
            @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            @"C:\dev\fukamin\development\windows-virtual-audio-cable",
            new Dictionary<string, string>(StringComparer.Ordinal));
    }

    private sealed class FakeBindingVerifier(
        bool trusted,
        FakeBindingLease? suppliedLease = null) : IFixedProcessBindingVerifier
    {
        public IFixedProcessBindingLease? TryAcquire(
            FixedProcessRequest request,
            FixedProcessLocation location) => trusted
                ? suppliedLease ?? new FakeBindingLease()
                : null;
    }

    private sealed class FakeBindingLease : IFixedProcessBindingLease
    {
        private readonly object _sync = new();
        private readonly CancellationTokenSource _breakCancellation = new();
        private readonly TaskCompletionSource<bool> _break = new(
            TaskCreationOptions.RunContinuationsAsynchronously);

        internal bool? ReportedProcessTreeStopped { get; private set; }

        public Task BreakRequested => _break.Task;

        public CancellationToken BreakCancellationToken => _breakCancellation.Token;

        public bool ConfirmBeforeExecution() => !_break.Task.IsCompleted;

        public bool ConfirmAfterExecution() => !_break.Task.IsCompleted;

        public void ReportBreakContainment(bool processTreeStopped) =>
            ReportedProcessTreeStopped = processTreeStopped;

        internal void RequestBreak()
        {
            lock (_sync)
            {
                _breakCancellation.Cancel();
                _break.TrySetResult(true);
            }
        }

        public void Dispose()
        {
            lock (_sync)
            {
                _breakCancellation.Dispose();
            }
        }
    }

    private sealed class PureBindingCatalog(bool includeDriverPackageRollback = false) :
        IFixedProcessBindingCatalog
    {
        private static readonly FixedBindingPath OperatorOutputMembership = new(
            "output/proof-operator/membership",
            @"C:\fixed\operator-output",
            FixedBindingPathKind.OutputDirectoryMembership,
            Digest('e'));
        private static readonly FixedBindingPath ReceiptOutputMembership = new(
            "output/protected-receipts/membership",
            @"C:\fixed\receipts-output",
            FixedBindingPathKind.OutputDirectoryMembership,
            Digest('f'));
        private static readonly FixedBindingPath LiveOutputMembership = new(
            "output/live-audio/membership",
            @"C:\fixed\live-output",
            FixedBindingPathKind.OutputDirectoryMembership,
            Digest('0'));
        private static readonly IReadOnlyList<FixedBindingPath> OutputMembershipPaths =
        [
            OperatorOutputMembership,
            ReceiptOutputMembership,
            LiveOutputMembership,
        ];
        private static readonly IReadOnlyList<FixedBindingPath> LoaderPaths =
        [
            new FixedBindingPath(
                "loader/cwd/wvac/membership",
                @"C:\fixed",
                FixedBindingPathKind.ExactDirectoryMembership,
                Digest('6')),
            new FixedBindingPath(
                "loader/app/windows-powershell/membership",
                @"C:\fixed",
                FixedBindingPathKind.ExactDirectoryMembership,
                Digest('7')),
            new FixedBindingPath(
                "loader/app/windows-powershell/file/0000",
                @"C:\fixed\powershell.exe",
                FixedBindingPathKind.File),
        ];
        private static readonly IReadOnlyList<FixedBindingPath> BootstrapPaths =
        [
            new FixedBindingPath("pure/bootstrap", @"C:\fixed\powershell.exe",
                FixedBindingPathKind.File),
            .. OutputMembershipPaths,
            .. LoaderPaths,
        ];
        private static readonly IReadOnlyList<FixedBindingPath> SessionPaths =
        [
            new FixedBindingPath("readiness/powershell", @"C:\fixed\powershell.exe",
                FixedBindingPathKind.File),
            new FixedBindingPath("readiness/cmd", @"C:\fixed\cmd.exe",
                FixedBindingPathKind.File),
            new FixedBindingPath("readiness/script", @"C:\fixed\readiness.ps1",
                FixedBindingPathKind.File),
            new FixedBindingPath("readiness/bcdedit", @"C:\fixed\bcdedit.exe",
                FixedBindingPathKind.File),
            new FixedBindingPath("readiness/pnputil", @"C:\fixed\pnputil.exe",
                FixedBindingPathKind.File),
            new FixedBindingPath("readiness/package-inf", @"C:\fixed\package\VirtualAudioCable.inf",
                FixedBindingPathKind.File),
            new FixedBindingPath("readiness/package-sys", @"C:\fixed\package\wvac.sys",
                FixedBindingPathKind.File),
            new FixedBindingPath("readiness/package-cat", @"C:\fixed\package\wvac.cat",
                FixedBindingPathKind.File),
            new FixedBindingPath("readiness/devgen", @"C:\fixed\devgen.exe",
                FixedBindingPathKind.File),
            new FixedBindingPath("readiness/inf2cat", @"C:\fixed\Inf2Cat.exe",
                FixedBindingPathKind.File),
            new FixedBindingPath("readiness/signtool", @"C:\fixed\signtool.exe",
                FixedBindingPathKind.File),
            new FixedBindingPath("readiness/bitlocker-format",
                @"C:\fixed\BitLocker.Format.ps1xml", FixedBindingPathKind.File),
            new FixedBindingPath("readiness/bitlocker-manifest",
                @"C:\fixed\BitLocker.psd1", FixedBindingPathKind.File),
            new FixedBindingPath("readiness/bitlocker-module",
                @"C:\fixed\BitLocker.psm1", FixedBindingPathKind.File),
            new FixedBindingPath("readiness/bitlocker-structures",
                @"C:\fixed\Microsoft.BitLocker.Structures.dll", FixedBindingPathKind.File),
            new FixedBindingPath("readiness/bitlocker-localized-data",
                @"C:\fixed\ja-JP\BitLocker.psd1", FixedBindingPathKind.File),
            .. OutputMembershipPaths,
            .. LoaderPaths,
        ];
        private static readonly IReadOnlyList<FixedBindingPath> DotnetSessionPaths =
        [
            .. OutputMembershipPaths,
            new FixedBindingPath(
                "dotnet/runtime-parent-membership",
                @"C:\fixed\dotnet\shared\Microsoft.NETCore.App",
                FixedBindingPathKind.DirectoryMembership,
                Digest('c')),
            new FixedBindingPath(
                "dotnet/hostfxr-parent-membership",
                @"C:\fixed\dotnet\host\fxr",
                FixedBindingPathKind.DirectoryMembership,
                Digest('d')),
            new FixedBindingPath(
                "dotnet/executable",
                @"C:\fixed\dotnet\dotnet.exe",
                FixedBindingPathKind.File),
            .. LoaderPaths,
        ];
        private static readonly IReadOnlyList<FixedBindingPath> LiveSessionPaths =
        [
            .. DotnetSessionPaths,
        ];

        private static readonly IReadOnlyList<FixedBindingPath> DriverPackageSessionPaths =
        [
            new FixedBindingPath(
                "system/pnputil.exe",
                @"C:\Windows\System32\pnputil.exe",
                FixedBindingPathKind.File),
            .. OutputMembershipPaths,
        ];

        public IReadOnlyList<FixedProcessOperation> SessionOperations =>
            includeDriverPackageRollback
                ?
                [
                    FixedProcessOperation.CollectReadiness,
                    FixedProcessOperation.DeleteDriverPackage,
                    FixedProcessOperation.ProtectedReceiptsSelftest,
                    FixedProcessOperation.LiveAudioSelftest,
                ]
                :
                [
                FixedProcessOperation.CollectReadiness,
                FixedProcessOperation.ProtectedReceiptsSelftest,
                FixedProcessOperation.LiveAudioSelftest,
                ];

        public FixedProcessLocation Resolve(
            FixedProcessOperation operation,
            FixedExecutable executable) => new(
                @"C:\fixed\powershell.exe",
                @"C:\fixed",
                new Dictionary<string, string>(StringComparer.Ordinal));

        public IReadOnlyList<FixedBindingPath> GetBindingPaths(
            FixedProcessOperation operation) => operation == FixedProcessOperation.CollectPins
                ? BootstrapPaths
                : operation == FixedProcessOperation.CollectReadiness
                    ? SessionPaths
                    : operation == FixedProcessOperation.ProtectedReceiptsSelftest
                        ? DotnetSessionPaths
                        : operation == FixedProcessOperation.LiveAudioSelftest
                            ? LiveSessionPaths
                            : includeDriverPackageRollback &&
                              operation == FixedProcessOperation.DeleteDriverPackage
                                ? DriverPackageSessionPaths
                                : throw new OperatorException(OperatorReason.ProcessRejected);
    }

    private sealed class PurePinBoundRunner(
        PureBindingCatalog catalog,
        PinBoundProcessBindingController controller,
        byte[] pinSample) : IFixedProcessRunner
    {
        internal int CallCount { get; private set; }

        internal List<byte[]> ReturnedPinBuffers { get; } = [];

        public ValueTask<ProcessExecutionResult> RunAsync(
            FixedProcessRequest request,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CallCount++;
            try
            {
                if (!FixedProcessCatalog.Validate(request) ||
                    request.Operation is not FixedProcessOperation.CollectPins and
                        not FixedProcessOperation.CollectReadiness)
                {
                    return ValueTask.FromResult(Rejected());
                }

                FixedProcessLocation location = catalog.Resolve(
                    request.Operation,
                    request.Executable);
                IFixedProcessBindingLease? lease = controller.TryAcquire(request, location);
                if (lease is null)
                {
                    return ValueTask.FromResult(Rejected());
                }

                using (lease)
                {
                    if (!lease.ConfirmBeforeExecution() || !lease.ConfirmAfterExecution())
                    {
                        return ValueTask.FromResult(Rejected());
                    }
                }

                byte[] stdout = request.Operation == FixedProcessOperation.CollectPins
                    ? pinSample.ToArray()
                    : [];
                if (request.Operation == FixedProcessOperation.CollectPins)
                {
                    ReturnedPinBuffers.Add(stdout);
                }
                return ValueTask.FromResult(new ProcessExecutionResult(
                    ProcessExecutionStatus.Completed,
                    exitCode: 0,
                    stdout,
                    stdout.LongLength,
                    StrictJson.Sha256Hex(stdout),
                    stderrBytes: 0,
                    StrictJson.Sha256Hex([]),
                    processMayBeAlive: false,
                    exitDrainUncertain: false,
                    processMayHaveRun: true));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(request.Stdin);
                CryptographicOperations.ZeroMemory(request.Secret);
            }
        }

        private static ProcessExecutionResult Rejected() => new(
            ProcessExecutionStatus.Rejected,
            exitCode: null,
            stdout: [],
            stdoutBytes: 0,
            StrictJson.Sha256Hex([]),
            stderrBytes: 0,
            StrictJson.Sha256Hex([]),
            processMayBeAlive: false,
            exitDrainUncertain: false,
            processMayHaveRun: false);
    }

    private sealed class PureIdentityReader : IFixedFileIdentityReader
    {
        private readonly object _gate = new();
        private readonly HashSet<PureIdentityLease> _active = [];

        internal string? DriftLogicalId { get; set; }

        internal string? DriftAfterOpenLogicalId { get; set; }

        internal int DriftRevision { get; set; } = 1;

        internal int ActiveLeaseCount
        {
            get
            {
                lock (_gate)
                {
                    return _active.Count;
                }
            }
        }

        internal int RequestBreak(string logicalId)
        {
            PureIdentityLease[] leases;
            lock (_gate)
            {
                leases = _active.Where(lease => string.Equals(
                    lease.Identity.LogicalId,
                    logicalId,
                    StringComparison.Ordinal)).ToArray();
            }
            foreach (PureIdentityLease lease in leases)
            {
                lease.RequestBreak();
            }
            return leases.Length;
        }

        public IFixedFileIdentityLease OpenVerified(FixedBindingPath bindingPath)
        {
            FixedFileIdentity identity = CreateIdentity(bindingPath);
            if ((bindingPath.Kind is FixedBindingPathKind.DirectoryMembership or
                    FixedBindingPathKind.OutputDirectoryMembership or
                    FixedBindingPathKind.ExactDirectoryMembership) &&
                !string.Equals(
                    identity.Sha256,
                    bindingPath.ExpectedMembershipSha256,
                    StringComparison.Ordinal))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            if (string.Equals(
                    DriftAfterOpenLogicalId,
                    bindingPath.LogicalId,
                    StringComparison.Ordinal))
            {
                DriftAfterOpenLogicalId = null;
                DriftLogicalId = bindingPath.LogicalId;
            }
            PureIdentityLease lease = new(this, bindingPath, identity);
            lock (_gate)
            {
                _active.Add(lease);
            }
            return lease;
        }

        private FixedFileIdentity CreateIdentity(FixedBindingPath bindingPath)
        {
            int revision = string.Equals(
                DriftLogicalId,
                bindingPath.LogicalId,
                StringComparison.Ordinal) ? DriftRevision : 0;
            if (revision is < 0 or > 25)
            {
                throw new InvalidOperationException();
            }
            return new FixedFileIdentity(
                bindingPath.LogicalId,
                bindingPath.Kind,
                volumeSerialNumber: 1,
                fileIndex: 2,
                length: 3 + revision,
                lastWriteFileTime: 4 + revision,
                attributes: 0,
                sha256: (bindingPath.Kind is FixedBindingPathKind.DirectoryMembership or
                        FixedBindingPathKind.OutputDirectoryMembership or
                        FixedBindingPathKind.ExactDirectoryMembership) && revision == 0
                    ? bindingPath.ExpectedMembershipSha256 ?? throw new InvalidOperationException()
                    : string.Equals(
                            bindingPath.LogicalId,
                            "system/pnputil.exe",
                            StringComparison.Ordinal) && revision == 0
                        ? Digest('5')
                        : new string((char)('a' + revision), 64));
        }

        private void Remove(PureIdentityLease lease)
        {
            lock (_gate)
            {
                _active.Remove(lease);
            }
        }

        private sealed class PureIdentityLease : IFixedFileIdentityLease
        {
            private readonly PureIdentityReader _owner;
            private readonly FixedBindingPath _path;
            private readonly CancellationTokenSource _breakCancellation = new();
            private readonly TaskCompletionSource<bool> _break = new(
                TaskCreationOptions.RunContinuationsAsynchronously);
            private bool _disposed;

            internal PureIdentityLease(
                PureIdentityReader owner,
                FixedBindingPath path,
                FixedFileIdentity identity)
            {
                _owner = owner;
                _path = path;
                Identity = identity;
            }

            public FixedFileIdentity Identity { get; }

            public Task BreakRequested => _break.Task;

            public CancellationToken BreakCancellationToken => _breakCancellation.Token;

            public bool IsBreakRequested => _break.Task.IsCompleted;

            public bool ConfirmCurrent() => !_disposed && !IsBreakRequested &&
                Identity.Matches(_owner.CreateIdentity(_path));

            internal void RequestBreak()
            {
                _break.TrySetResult(true);
                _breakCancellation.Cancel();
            }

            public void Dispose()
            {
                if (_disposed)
                {
                    return;
                }
                _disposed = true;
                _owner.Remove(this);
                _breakCancellation.Dispose();
            }
        }
    }

    private sealed class FakeResumeCancellationSeam(
        Action? before = null,
        Action? after = null) : IResumeCancellationSeam
    {
        internal int BeforeCallCount { get; private set; }

        internal int AfterCallCount { get; private set; }

        public void BeforeNativeResume()
        {
            BeforeCallCount++;
            before?.Invoke();
        }

        public void AfterNativeResume()
        {
            AfterCallCount++;
            after?.Invoke();
        }
    }

    private sealed class FakeProcessFactory(FakeChildProcess process) : IFixedChildProcessFactory
    {
        internal int CreateCount { get; private set; }

        internal System.Diagnostics.ProcessStartInfo? LastStartInfo { get; private set; }

        internal bool LastCreateSecretChannel { get; private set; }

        internal FixedChildCreateStatus CreateStatus { get; init; } =
            FixedChildCreateStatus.Created;

        internal bool ThrowOnCreate { get; init; }

        internal FixedChildCreateResult? CreateResultOverride { get; init; }

        public bool SupportsAuditedSecretChannel { get; init; }

        public FixedChildCreateResult TryCreateSuspended(
            System.Diagnostics.ProcessStartInfo startInfo,
            bool createSecretChannel)
        {
            CreateCount++;
            LastStartInfo = startInfo;
            LastCreateSecretChannel = createSecretChannel;
            if (ThrowOnCreate)
            {
                throw new InvalidOperationException();
            }
            if (CreateResultOverride is FixedChildCreateResult result)
            {
                return result;
            }

            return CreateStatus switch
            {
                FixedChildCreateStatus.Created => FixedChildCreateResult.Created(process),
                FixedChildCreateStatus.NotCreated => FixedChildCreateResult.NotCreated(),
                FixedChildCreateStatus.CreatedCleanupUncertain =>
                    FixedChildCreateResult.CreatedCleanupUncertain(),
                _ => throw new InvalidOperationException(),
            };
        }
    }

    private sealed class FakeKillOnCloseJobFactory(FakeKillOnCloseJob job) : IKillOnCloseJobFactory
    {
        public IKillOnCloseJob? TryCreate() => job;
    }

    private sealed class FakeKillOnCloseJob : IKillOnCloseJob
    {
        private readonly bool _assignSucceeded;
        private readonly bool _terminateSucceeded;
        private readonly bool _closeSucceeded;
        private readonly bool _signalExitOnTermination;
        private readonly Action? _onAssigned;
        private readonly uint[] _accountingSequence;
        private readonly bool _repeatLastAccounting;
        private FakeChildProcess? _process;
        private int _accountingIndex;
        private uint? _lastActiveProcesses;

        internal FakeKillOnCloseJob(
            bool assignSucceeded,
            bool terminateSucceeded = true,
            bool closeSucceeded = true,
            bool signalExitOnTermination = true,
            uint[]? accountingSequence = null,
            bool repeatLastAccounting = true,
            Action? onAssigned = null)
        {
            _assignSucceeded = assignSucceeded;
            _terminateSucceeded = terminateSucceeded;
            _closeSucceeded = closeSucceeded;
            _signalExitOnTermination = signalExitOnTermination;
            _accountingSequence = accountingSequence ?? [0];
            _repeatLastAccounting = repeatLastAccounting;
            _onAssigned = onAssigned;
        }

        internal int TerminateCallCount { get; private set; }

        internal int AccountingReadCount { get; private set; }

        internal int CloseCallCount { get; private set; }

        internal bool CloseObservedAfterZero { get; private set; }

        public bool TryAssign(IFixedChildProcess process)
        {
            _process = process as FakeChildProcess;
            if (_assignSucceeded)
            {
                _onAssigned?.Invoke();
            }

            return _assignSucceeded;
        }

        public bool TryTerminate()
        {
            TerminateCallCount++;
            if (_signalExitOnTermination && _terminateSucceeded)
            {
                _process?.SignalExit();
            }

            return _terminateSucceeded;
        }

        public bool TryReadAccounting(out JobAccountingSnapshot snapshot)
        {
            AccountingReadCount++;
            if (_accountingSequence.Length == 0 ||
                (_accountingIndex >= _accountingSequence.Length && !_repeatLastAccounting))
            {
                snapshot = default;
                return false;
            }

            int index = Math.Min(_accountingIndex, _accountingSequence.Length - 1);
            uint active = _accountingSequence[index];
            _accountingIndex++;
            _lastActiveProcesses = active;
            snapshot = new JobAccountingSnapshot(active);
            return true;
        }

        public bool TryClose()
        {
            CloseCallCount++;
            CloseObservedAfterZero = _lastActiveProcesses == 0;
            return _closeSucceeded;
        }

        public void Dispose() => TryClose();
    }

    private sealed class FakeChildProcess : IFixedChildProcess
    {
        private readonly TaskCompletionSource<bool> _exit = new(
            TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly MemoryStream _stdout;
        private readonly MemoryStream _stderr;
        private readonly TaskCompletionSource<bool> _blockedWrite = new(
            TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _blockedComplete = new(
            TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _blockedSecretWrite = new(
            TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _blockedSecretComplete = new(
            TaskCreationOptions.RunContinuationsAsynchronously);

        internal FakeChildProcess(byte[] stdout, byte[] stderr, bool exitInitially)
        {
            _stdout = new MemoryStream(stdout, writable: false);
            _stderr = new MemoryStream(stderr, writable: false);
            if (exitInitially)
            {
                SignalExit();
            }
        }

        internal bool ResumeSucceeds { get; init; } = true;

        internal bool TerminateDirectSucceeds { get; init; } = true;

        internal bool BlockStdinWrite { get; init; }

        internal bool BlockStdinComplete { get; init; }

        internal bool BlockSecretWrite { get; init; }

        internal bool BlockSecretComplete { get; init; }

        internal bool AbortCompletesStdinOperations { get; init; } = true;

        internal bool AbortCompletesSecretOperations { get; init; } = true;

        internal bool SecretChannelAvailable { get; init; }

        internal Action? OnStdinWriteStarted { get; init; }

        internal Action? OnStdinWriteObserved { get; init; }

        internal Action? OnSecretWriteStarted { get; init; }

        internal Action? OnSecretWriteObserved { get; init; }

        internal int ResumeCallCount { get; private set; }

        internal int TerminateDirectCallCount { get; private set; }

        internal int AbortStdinCallCount { get; private set; }

        internal int SecretCompleteCallCount { get; private set; }

        internal int AbortSecretCallCount { get; private set; }

        internal byte[]? PendingStdinLease { get; private set; }

        internal byte[]? PendingSecretLease { get; private set; }

        internal int SecretPayloadLength { get; private set; }

        internal string SecretPayloadSha256 { get; private set; } = string.Empty;

        internal bool CodeStarted { get; private set; }

        public Stream StandardOutput => _stdout;

        public Stream StandardError => _stderr;

        public bool HasSecretChannel => SecretChannelAvailable;

        public bool TryUseProcessHandle(Func<IntPtr, bool> action) => action(new IntPtr(42));

        public ValueTask WriteStandardInputAsync(
            ReadOnlyMemory<byte> value,
            CancellationToken cancellationToken)
        {
            if (MemoryMarshal.TryGetArray(value, out ArraySegment<byte> segment))
            {
                PendingStdinLease = segment.Array;
            }
            OnStdinWriteObserved?.Invoke();
            OnStdinWriteStarted?.Invoke();
            return BlockStdinWrite
                ? new ValueTask(_blockedWrite.Task)
                : ValueTask.CompletedTask;
        }

        public ValueTask CompleteStandardInputAsync(CancellationToken cancellationToken) =>
            BlockStdinComplete
                ? new ValueTask(_blockedComplete.Task)
                : ValueTask.CompletedTask;

        public ValueTask WriteSecretAsync(
            ReadOnlyMemory<byte> value,
            CancellationToken cancellationToken)
        {
            if (!SecretChannelAvailable)
            {
                return ValueTask.FromException(new InvalidOperationException());
            }

            if (MemoryMarshal.TryGetArray(value, out ArraySegment<byte> segment))
            {
                PendingSecretLease = segment.Array;
            }
            SecretPayloadLength = value.Length;
            SecretPayloadSha256 = Convert.ToHexString(SHA256.HashData(value.Span))
                .ToLowerInvariant();
            OnSecretWriteObserved?.Invoke();
            OnSecretWriteStarted?.Invoke();
            return BlockSecretWrite
                ? new ValueTask(_blockedSecretWrite.Task)
                : ValueTask.CompletedTask;
        }

        public ValueTask CompleteSecretAsync(CancellationToken cancellationToken)
        {
            SecretCompleteCallCount++;
            if (!SecretChannelAvailable)
            {
                return ValueTask.FromException(new InvalidOperationException());
            }

            return BlockSecretComplete
                ? new ValueTask(_blockedSecretComplete.Task)
                : ValueTask.CompletedTask;
        }

        public void AbortStandardInput()
        {
            AbortStdinCallCount++;
            if (AbortCompletesStdinOperations)
            {
                _blockedWrite.TrySetResult(true);
                _blockedComplete.TrySetResult(true);
            }
        }

        public void AbortSecret()
        {
            AbortSecretCallCount++;
            if (AbortCompletesSecretOperations)
            {
                _blockedSecretWrite.TrySetResult(true);
                _blockedSecretComplete.TrySetResult(true);
            }
        }

        public bool TryResume()
        {
            ResumeCallCount++;
            if (ResumeSucceeds)
            {
                CodeStarted = true;
            }

            return ResumeSucceeds;
        }

        public Task WaitForExitAsync(CancellationToken cancellationToken) =>
            cancellationToken.CanBeCanceled
                ? _exit.Task.WaitAsync(cancellationToken)
                : _exit.Task;

        public bool TryGetExitCode(out int exitCode)
        {
            exitCode = 0;
            return _exit.Task.IsCompletedSuccessfully;
        }

        public bool TryTerminateDirect()
        {
            TerminateDirectCallCount++;
            if (TerminateDirectSucceeds)
            {
                SignalExit();
            }

            return TerminateDirectSucceeds;
        }

        internal void SignalExit() => _exit.TrySetResult(true);

        internal void CompleteBlockedStdinWrite() => _blockedWrite.TrySetResult(true);

        internal void CompleteBlockedSecretWrite() => _blockedSecretWrite.TrySetResult(true);

        public void Dispose()
        {
            AbortStandardInput();
            AbortSecret();
            _stdout.Dispose();
            _stderr.Dispose();
        }
    }

    private sealed class FakeProcessRunnerClock(
        bool operationTimeoutImmediately = false,
        bool cleanupDeadlineImmediately = false,
        bool accountingPollImmediately = true) : IProcessRunnerClock
    {
        private static readonly Task Never = Task.Delay(Timeout.InfiniteTimeSpan);

        public Task DelayAsync(
            ProcessDelayKind kind,
            TimeSpan delay,
            CancellationToken cancellationToken) => kind switch
            {
                ProcessDelayKind.OperationTimeout when operationTimeoutImmediately => Task.CompletedTask,
                ProcessDelayKind.CleanupDeadline when cleanupDeadlineImmediately => Task.CompletedTask,
                ProcessDelayKind.AccountingPoll when accountingPollImmediately => Task.CompletedTask,
                _ => Never,
            };
    }

    private sealed record FakeProcessDefinition(int ExitCode, byte[] Stdout);

    private sealed record PreflightKeyCheck(
        PreflightProcessStep Step,
        int KeyLength,
        bool MatchedExpectedKey);

    private sealed class TrustedSelfTestApprovalAuthority : IApprovalAuthority
    {
        internal static readonly TrustedSelfTestApprovalAuthority Instance = new();

        private TrustedSelfTestApprovalAuthority()
        {
        }

        public RecoverySnapshot InitializeOrRecover(
            ReceiptOperatorFacade receiptAuthority,
            ManifestV2.ValidatedPreflightV2 validatedPreflight,
            ReadOnlySpan<byte> privacyDigestKey,
            byte[] ownerGrantEnvelope)
        {
            ArgumentNullException.ThrowIfNull(receiptAuthority);
            ArgumentNullException.ThrowIfNull(validatedPreflight);
            ArgumentNullException.ThrowIfNull(ownerGrantEnvelope);
            string runId = Guid.NewGuid().ToString("D");
            ManifestInput manifest = validatedPreflight.Materialize(runId);
            JsonElement firstPin = manifest.PreflightEvidence.GetProperty("pinSamples")[0];
            ConsumedGrantInitializationBindingV4 binding = new(
                "11111111-1111-4111-8111-111111111111",
                runId,
                manifest.TargetScopeSha256,
                Digest('a'),
                Digest('b'),
                "22222222-2222-4222-8222-222222222222",
                Digest('c'),
                1,
                Digest('d'),
                manifest.SourceCommit,
                manifest.SourceTree,
                firstPin.GetProperty("observerSourceCommit").GetString()!,
                firstPin.GetProperty("observerSourceTree").GetString()!,
                manifest.ApprovedPinSetSha256,
                Digest('e'),
                manifest.TrialMatrixSha256);
            return receiptAuthority.InitializeForConsumedGrantV4(
                validatedPreflight,
                privacyDigestKey,
                binding);
        }
    }

    private static ApprovalGrantV2 ActivatedApproval(
        ManifestV2.ValidatedPreflightV2 validated)
    {
        ApprovalGrantV2 approval =
            ApprovalGrantV2.IssueForTrustedSelfTestAuthority(validated);
        Require(approval.TryActivate(validated));
        return approval;
    }

    private sealed class CollectorFixture
    {
        private readonly Dictionary<PreflightProcessStep, FakeProcessDefinition> _definitions;

        internal CollectorFixture(string? secondPinSourceCommit = null)
        {
            ManifestInput input = Wvac.ProtectedReceipts.SelfTests.TestManifestInput();
            ExpectedPinSetSha256 = input.ApprovedPinSetSha256;
            JsonElement preflight = input.PreflightEvidence;
            JsonElement firstPin = preflight.GetProperty("pinSamples")[0];
            JsonElement secondPin = preflight.GetProperty("pinSamples")[1];
            if (secondPinSourceCommit is not null)
            {
                Dictionary<string, object?> changed = secondPin.EnumerateObject().ToDictionary(
                    static property => property.Name,
                    static property => (object?)property.Value.Clone(),
                    StringComparer.Ordinal);
                changed["sourceCommit"] = secondPinSourceCommit;
                secondPin = StrictJson.ToElement(changed);
            }

            FirstPinReference = JsonLine(firstPin);
            SecondPinReference = JsonLine(secondPin);
            JsonElement readiness = preflight.GetProperty("readinessSamples");
            JsonElement snapshots = preflight.GetProperty("audioSnapshots");
            JsonElement probes = preflight.GetProperty("diagnosticProbes");
            JsonElement attestor = preflight.GetProperty("targetAbsentAttestor");
            JsonElement observer = preflight.GetProperty("observerPreflight");
            JsonElement ordinary = preflight.GetProperty("ordinaryAudioSmokeEvidence");
            JsonElement source = preflight.GetProperty("sourceVerification");
            JsonElement root = preflight.GetProperty("missingRootVerification")
                .GetProperty("publicResult");

            _definitions = new Dictionary<PreflightProcessStep, FakeProcessDefinition>
            {
                [PreflightProcessStep.RootAbsentStart] =
                    Definition(3, root),
                [PreflightProcessStep.ReadinessFirst] =
                    Definition(0, readiness[0]),
                [PreflightProcessStep.ReadinessSecond] =
                    Definition(0, readiness[1]),
                [PreflightProcessStep.BaselineSnapshotFirst] =
                    Definition(0, snapshots[0]),
                [PreflightProcessStep.BaselineSnapshotSecond] =
                    Definition(0, snapshots[1]),
                [PreflightProcessStep.DiagnosticProbeFirst] =
                    Definition(4, probes[0].GetProperty("publicResult")),
                [PreflightProcessStep.DiagnosticProbeSecond] =
                    Definition(4, probes[1].GetProperty("publicResult")),
                [PreflightProcessStep.TargetAbsentAttestor] =
                    Definition(4, attestor.GetProperty("publicResult")),
                [PreflightProcessStep.ObserverPreflight] =
                    ObserverDefinition(observer),
                [PreflightProcessStep.OrdinarySnapshotBefore] =
                    Definition(0, ordinary.GetProperty("beforeSnapshot")),
                [PreflightProcessStep.OrdinaryAudioSmoke] =
                    Definition(0, ordinary.GetProperty("smokePublic")),
                [PreflightProcessStep.OrdinarySnapshotAfter] =
                    Definition(0, ordinary.GetProperty("afterSnapshot")),
                [PreflightProcessStep.OrdinaryObserver] =
                    ObserverDefinition(ordinary.GetProperty("observer")),
                [PreflightProcessStep.LiveAudioSelftest] =
                    Definition(0, source.GetProperty("liveHarnessSelftest")
                        .GetProperty("publicResult")),
                [PreflightProcessStep.ProtectedReceiptsSelftest] =
                    Definition(0, source.GetProperty("protectedReceiptsSelftest")
                        .GetProperty("publicResult")),
                [PreflightProcessStep.RootAbsentEnd] =
                    Definition(3, root),
            };
        }

        internal string ExpectedPinSetSha256 { get; }

        internal byte[] FirstPinReference { get; }

        internal byte[] SecondPinReference { get; }

        internal void SetJsonLine(
            PreflightProcessStep step,
            int exitCode,
            JsonElement value) => _definitions[step] = Definition(exitCode, value);

        internal FakePreflightSession CreateSession(
            byte[] expectedKey,
            PreflightProcessStep? failureStep = null,
            Func<PreflightProcessStep, FakeProcessDefinition, ProcessExecutionResult?>?
                resultOverride = null,
            PreflightProcessStep? cancelAtStep = null,
            CancellationTokenSource? cancellationSource = null) => new(
                ExpectedPinSetSha256,
                FirstPinReference,
                SecondPinReference,
                _definitions,
                expectedKey,
                failureStep,
                resultOverride,
                cancelAtStep,
                cancellationSource);

        private static FakeProcessDefinition Definition(int exitCode, JsonElement value) =>
            new(exitCode, JsonLine(value));

        private static FakeProcessDefinition ObserverDefinition(JsonElement observer)
        {
            byte[] ready = JsonLine(observer.GetProperty("readyPublic"));
            byte[] final = JsonLine(observer.GetProperty("finalPublic"));
            try
            {
                byte[] combined = new byte[ready.Length + final.Length];
                ready.CopyTo(combined, 0);
                final.CopyTo(combined, ready.Length);
                return new FakeProcessDefinition(0, combined);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ready);
                CryptographicOperations.ZeroMemory(final);
            }
        }

        private static byte[] JsonLine(JsonElement value)
        {
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(value);
            try
            {
                byte[] line = new byte[json.Length + 1];
                json.CopyTo(line, 0);
                line[^1] = (byte)'\n';
                return line;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(json);
            }
        }
    }

    private sealed class FakePreflightSessionFactory(FakePreflightSession? session)
        : IPreflightPinBoundProcessSessionFactory
    {
        internal int CallCount { get; private set; }

        public ValueTask<IPreflightPinBoundProcessSession?> OpenAsync(
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CallCount++;
            return ValueTask.FromResult<IPreflightPinBoundProcessSession?>(session);
        }
    }

    private sealed class FakePreflightSession : IPreflightPinBoundProcessSession
    {
        private readonly byte[] _firstPin;
        private readonly byte[] _secondPin;
        private readonly IReadOnlyDictionary<PreflightProcessStep, FakeProcessDefinition>
            _definitions;
        private readonly byte[] _expectedKey;
        private readonly PreflightProcessStep? _failureStep;
        private readonly Func<
            PreflightProcessStep,
            FakeProcessDefinition,
            ProcessExecutionResult?>? _resultOverride;
        private readonly PreflightProcessStep? _cancelAtStep;
        private readonly CancellationTokenSource? _cancellationSource;
        private bool _pinsRetained;

        internal FakePreflightSession(
            string approvedPinSetSha256,
            byte[] firstPin,
            byte[] secondPin,
            IReadOnlyDictionary<PreflightProcessStep, FakeProcessDefinition> definitions,
            byte[] expectedKey,
            PreflightProcessStep? failureStep,
            Func<PreflightProcessStep, FakeProcessDefinition, ProcessExecutionResult?>?
                resultOverride,
            PreflightProcessStep? cancelAtStep,
            CancellationTokenSource? cancellationSource)
        {
            ApprovedPinSetSha256 = approvedPinSetSha256;
            _firstPin = firstPin;
            _secondPin = secondPin;
            _definitions = definitions;
            _expectedKey = expectedKey;
            _failureStep = failureStep;
            _resultOverride = resultOverride;
            _cancelAtStep = cancelAtStep;
            _cancellationSource = cancellationSource;
        }

        public string ApprovedPinSetSha256 { get; }

        internal List<PreflightProcessStep> Calls { get; } = [];

        internal List<PreflightKeyCheck> KeyChecks { get; } = [];

        internal bool Disposed { get; private set; }

        public RetainedPreflightPinSamples RetainPinSamples()
        {
            if (_pinsRetained || Disposed)
            {
                throw new InvalidOperationException();
            }
            _pinsRetained = true;
            return new RetainedPreflightPinSamples(_firstPin, _secondPin);
        }

        public ValueTask<ProcessExecutionResult> RunAsync(
            PreflightProcessStep step,
            ReadOnlyMemory<byte> privacyDigestKey,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Disposed || !_pinsRetained || !_definitions.TryGetValue(step, out var definition))
            {
                throw new InvalidOperationException();
            }

            Calls.Add(step);
            KeyChecks.Add(new PreflightKeyCheck(
                step,
                privacyDigestKey.Length,
                privacyDigestKey.IsEmpty || privacyDigestKey.Span.SequenceEqual(_expectedKey)));
            if (_cancelAtStep == step)
            {
                _cancellationSource?.Cancel();
                throw new OperationCanceledException(
                    _cancellationSource?.Token ?? cancellationToken);
            }
            if (_failureStep == step)
            {
                string empty = StrictJson.Sha256Hex([]);
                return ValueTask.FromResult(new ProcessExecutionResult(
                    ProcessExecutionStatus.Rejected,
                    null,
                    [],
                    0,
                    empty,
                    0,
                    empty,
                    processMayBeAlive: false,
                    exitDrainUncertain: false,
                    processMayHaveRun: false));
            }

            ProcessExecutionResult? overridden = _resultOverride?.Invoke(step, definition);
            return ValueTask.FromResult(overridden ?? CompletedProcess(definition));
        }

        public void Dispose() => Disposed = true;
    }

    private sealed class FakeRawPreflightCollector : IPreflightEvidenceCollector
    {
        private readonly JsonElement _validationRequest;
        private bool _collected;

        internal FakeRawPreflightCollector(JsonElement validationRequest, byte[] key)
        {
            _validationRequest = validationRequest.Clone();
            KeyReference = key;
        }

        internal int CallCount { get; private set; }

        internal byte[] KeyReference { get; }

        public ValueTask<RawPreflightCollectionResult> CollectAsync(
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_collected)
            {
                throw new InvalidOperationException();
            }

            _collected = true;
            CallCount++;
            return ValueTask.FromResult(RawPreflightCollectionResult.Success(
                _validationRequest,
                KeyReference));
        }
    }

    private sealed class RecordingWorkflowDriver(
        Func<ReceiptOperatorFacade, RecoverySnapshot, WorkflowStepResult>? step = null)
        : IProofWorkflowDriver
    {
        internal int CallCount { get; private set; }

        public ValueTask<WorkflowStepResult> AdvanceAsync(
            ReceiptOperatorFacade receiptAuthority,
            RecoverySnapshot authenticatedSnapshot,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CallCount++;
            return ValueTask.FromResult(step?.Invoke(
                receiptAuthority,
                authenticatedSnapshot) ?? new WorkflowStepResult(
                    Succeeded: false,
                    OperatorReason.MutationNotImplemented));
        }
    }

    private sealed class ThrowingWorkflowDriver(string secret) : IProofWorkflowDriver
    {
        public ValueTask<WorkflowStepResult> AdvanceAsync(
            ReceiptOperatorFacade receiptAuthority,
            RecoverySnapshot authenticatedSnapshot,
            CancellationToken cancellationToken) => throw new InvalidOperationException(secret);
    }

    private sealed class FakeEphemeralProcessSafetyReader(EphemeralProcessSafetyState state)
        : IEphemeralProcessSafetyReader
    {
        public EphemeralProcessSafetyState Read() => state;
    }

    private sealed class FakeRootDeviceRollbackPort(
        RootDeviceRollbackObservation observation,
        Action? onCall = null) : IRootDeviceRollbackPort
    {
        internal int CallCount { get; private set; }

        public RootDeviceRollbackObservation RemoveOnceAndReadBack(
            ExactRollbackSelector selector)
        {
            ArgumentNullException.ThrowIfNull(selector);
            Require(selector.ToString() == nameof(ExactRollbackSelector));
            CallCount++;
            onCall?.Invoke();
            return observation;
        }
    }

    private sealed class FakeDriverPackageRollbackPort(
        DriverPackageRollbackObservation observation,
        Action? onCall = null) : IDriverPackageRollbackPort
    {
        internal int CallCount { get; private set; }

        public ValueTask<DriverPackageRollbackObservation> DeleteOnceAndReadBackAsync(
            ExactRollbackSelector selector,
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(selector);
            cancellationToken.ThrowIfCancellationRequested();
            Require(selector.ToString() == nameof(ExactRollbackSelector));
            Require(ContractPatterns.IsSha256(expectedPinSetSha256));
            CallCount++;
            onCall?.Invoke();
            return ValueTask.FromResult(observation);
        }
    }

    private static CertificateCreationObservation
        CompleteCertificateCreationObservation() => new(
            CertificateCreationReadbackState.Complete,
            CompleteCertificateRealization(),
            new string('c', 64));

    private static CertificateCreationObservation
        PartialCertificateCreationObservation() => new(
            CertificateCreationReadbackState.Partial,
            PartialCertificateRealization(),
            new string('d', 64));

    private static CertificateCreationObservation
        AbsentCertificateCreationObservation() => new(
            CertificateCreationReadbackState.Partial,
            AbsentCertificateRealization(),
            new string('e', 64));

    private static CertificateCreationObservation
        UnknownCertificateCreationObservation() => new(
            CertificateCreationReadbackState.Unknown,
            AbsentCertificateRealization(),
            new string('f', 64));

    private static PartialCertificateRealizationV2
        CompleteCertificateRealization() => new(
            keyPresent: true,
            myStorePresent: true,
            rootStorePresent: true,
            trustedPublisherStorePresent: true,
            thumbprint: new string('A', 40),
            publicDerSha256: new string('b', 64));

    private static PartialCertificateRealizationV2
        PartialCertificateRealization() => new(
            keyPresent: true,
            myStorePresent: false,
            rootStorePresent: false,
            trustedPublisherStorePresent: false,
            thumbprint: null,
            publicDerSha256: null);

    private static PartialCertificateRealizationV2
        AbsentCertificateRealization() => new(
            keyPresent: false,
            myStorePresent: false,
            rootStorePresent: false,
            trustedPublisherStorePresent: false,
            thumbprint: null,
            publicDerSha256: null);

    private sealed class FakeCertificateCreationClock(DateTimeOffset utcNow) :
        ICertificateCreationClock
    {
        public DateTimeOffset UtcNow => utcNow;
    }

    private sealed class FakeCertificateCreationNativeApi(
        IEnumerable<PartialCertificateRealizationV2> observations,
        string? throwOn = null) : ICertificateCreationNativeApi
    {
        private readonly Queue<PartialCertificateRealizationV2> _observations =
            new(observations);

        internal List<string> Calls { get; } = [];

        internal DateTimeOffset NotBefore { get; private set; }

        internal DateTimeOffset NotAfter { get; private set; }

        public PartialCertificateRealizationV2 ReadBack(
            CertificateCreationBinding binding)
        {
            Require(binding.ToString() == nameof(CertificateCreationBinding));
            Calls.Add("read");
            if (_observations.Count == 0)
            {
                throw new InvalidOperationException();
            }
            return _observations.Dequeue();
        }

        public void CreateMyCertificate(
            CertificateCreationBinding binding,
            DateTimeOffset notBefore,
            DateTimeOffset notAfter)
        {
            Require(binding.KeyContainerName.StartsWith(
                "WVAC_Test_Key_", StringComparison.Ordinal));
            Calls.Add("create-My");
            NotBefore = notBefore;
            NotAfter = notAfter;
            ThrowIfRequested("create-My");
        }

        public void AddPublicCertificateCopy(
            CertificateCreationBinding binding,
            StoreName storeName)
        {
            Require(binding.Subject.StartsWith("CN=WVAC Test ",
                StringComparison.Ordinal));
            string call = $"add-{storeName}";
            Calls.Add(call);
            ThrowIfRequested(call);
        }

        private void ThrowIfRequested(string call)
        {
            if (string.Equals(throwOn, call, StringComparison.Ordinal))
            {
                throw new InvalidOperationException();
            }
        }
    }

    private sealed class FakeCertificateCreationPort(
        CertificateCreationObservation createObservation,
        CertificateCreationObservation? readObservation = null,
        Action? onCreate = null) : ICertificateCreationPort
    {
        internal int CreateCallCount { get; private set; }

        internal int ReadCallCount { get; private set; }

        public CertificateCreationObservation CreateOnceAndReadBack(
            StoredManifest manifest)
        {
            Require(Guid.TryParseExact(manifest.RunId, "D", out _));
            CreateCallCount++;
            onCreate?.Invoke();
            return createObservation;
        }

        public CertificateCreationObservation ReadBack(StoredManifest manifest)
        {
            Require(Guid.TryParseExact(manifest.RunId, "D", out _));
            ReadCallCount++;
            return readObservation ?? createObservation;
        }
    }

    private sealed class FakeSignedAssetsCreationPort(
        byte[] inf,
        byte[] sys,
        byte[] cat,
        SignedAssetsCreationState state = SignedAssetsCreationState.Complete,
        Action? onCall = null) : ISignedAssetsCreationPort
    {
        internal int CallCount { get; private set; }

        public ValueTask<SignedAssetsCreationObservation> CreateOnceAndVerifyAsync(
            ReceiptOperatorFacade receiptAuthority,
            StoredManifest manifest,
            ExactRollbackSelector certificateSelector,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(certificateSelector.ToString() == nameof(ExactRollbackSelector));
            Require(Guid.TryParseExact(manifest.RunId, "D", out _));
            CallCount++;
            onCall?.Invoke();
            if (state != SignedAssetsCreationState.Complete)
            {
                return ValueTask.FromResult(new SignedAssetsCreationObservation(
                    state,
                    Digest('8'),
                    workspace: null));
            }

            ProtectedPackageWorkspaceLease workspace =
                receiptAuthority.CreateProtectedPackageWorkspace(inf, sys, cat);
            File.WriteAllBytes(
                workspace.SysPath,
                [.. sys, (byte)0x53]);
            File.WriteAllBytes(
                workspace.CatPath,
                [.. cat, (byte)0x43]);
            return ValueTask.FromResult(new SignedAssetsCreationObservation(
                SignedAssetsCreationState.Complete,
                Digest('8'),
                workspace));
        }
    }

    private sealed class FakeSignedAssetsProcessSessionFactory(
        FixedProcessOperation? failAt = null,
        FixedProcessOperation? uncertainAt = null) :
        IDriverPackageRollbackProcessSessionFactory
    {
        internal int OpenCount { get; private set; }

        internal List<FixedProcessOperation> Operations { get; } = [];

        internal bool Disposed { get; private set; }

        internal Action? OnDispose { get; set; }

        public ValueTask<IDriverPackageRollbackProcessSession?> OpenAsync(
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(ContractPatterns.IsSha256(expectedPinSetSha256));
            OpenCount++;
            return ValueTask.FromResult<IDriverPackageRollbackProcessSession?>(
                new FakeSignedAssetsProcessSession(this, failAt, uncertainAt));
        }

        private sealed class FakeSignedAssetsProcessSession(
            FakeSignedAssetsProcessSessionFactory owner,
            FixedProcessOperation? failAt,
            FixedProcessOperation? uncertainAt) :
            IDriverPackageRollbackProcessSession
        {
            public ValueTask<ProcessExecutionResult> RunAsync(
                FixedProcessRequest request,
                CancellationToken cancellationToken)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Require(FixedProcessCatalog.Validate(request));
                owner.Operations.Add(request.Operation);
                string empty = StrictJson.Sha256Hex([]);
                if (request.Operation == failAt)
                {
                    return ValueTask.FromResult(new ProcessExecutionResult(
                        ProcessExecutionStatus.Completed,
                        1,
                        [],
                        0,
                        empty,
                        0,
                        empty,
                        processMayBeAlive: false,
                        exitDrainUncertain: false,
                        processMayHaveRun: true));
                }
                if (request.Operation == uncertainAt)
                {
                    return ValueTask.FromResult(new ProcessExecutionResult(
                        ProcessExecutionStatus.ExitDrainUncertain,
                        null,
                        [],
                        0,
                        empty,
                        0,
                        empty,
                        processMayBeAlive: true,
                        exitDrainUncertain: true,
                        processMayHaveRun: true));
                }

                if (request.Operation == FixedProcessOperation.SignRunCopySys)
                {
                    string path = request.Arguments[^1];
                    File.WriteAllBytes(path, [.. File.ReadAllBytes(path), (byte)0x53]);
                }
                else if (request.Operation ==
                         FixedProcessOperation.RegenerateRunCopyCatalog)
                {
                    string directory = request.Arguments[0]["/driver:".Length..];
                    File.WriteAllBytes(
                        Path.Combine(directory, "wvac.cat"),
                        Encoding.UTF8.GetBytes("regenerated-catalog"));
                }
                else if (request.Operation == FixedProcessOperation.SignRunCopyCatalog)
                {
                    string path = request.Arguments[^1];
                    File.WriteAllBytes(path, [.. File.ReadAllBytes(path), (byte)0x43]);
                }
                return ValueTask.FromResult(new ProcessExecutionResult(
                    ProcessExecutionStatus.Completed,
                    0,
                    [],
                    0,
                    empty,
                    0,
                    empty,
                    processMayBeAlive: false,
                    exitDrainUncertain: false,
                    processMayHaveRun: true));
            }

            public void Dispose()
            {
                owner.OnDispose?.Invoke();
                owner.Disposed = true;
            }
        }
    }

    private sealed class FakeCertificateRollbackPort(
        CertificateRollbackObservation observation,
        Action? onCall = null) : ICertificateRollbackPort
    {
        internal int CallCount { get; private set; }

        public CertificateRollbackObservation RemoveOnceAndReadBack(
            ExactRollbackSelector selector)
        {
            ArgumentNullException.ThrowIfNull(selector);
            Require(selector.ToString() == nameof(ExactRollbackSelector));
            CallCount++;
            onCall?.Invoke();
            return observation;
        }
    }

    private sealed class FakeCertificateRollbackNativeApi :
        ICertificateRollbackNativeApi
    {
        private readonly Dictionary<CertificateRollbackArtifact,
            Queue<CertificateArtifactReadback>> _readbacks;
        private readonly IReadOnlyDictionary<CertificateRollbackArtifact,
            CertificateArtifactRemoval> _removals;

        internal FakeCertificateRollbackNativeApi(
            IReadOnlyDictionary<CertificateRollbackArtifact,
                IEnumerable<CertificateArtifactReadback>> readbacks,
            IReadOnlyDictionary<CertificateRollbackArtifact,
                CertificateArtifactRemoval> removals)
        {
            _readbacks = readbacks.ToDictionary(
                static pair => pair.Key,
                static pair => new Queue<CertificateArtifactReadback>(pair.Value));
            _removals = removals;
        }

        internal List<CertificateRollbackArtifact> ReadOrder { get; } = [];

        internal List<CertificateRollbackArtifact> RemoveOrder { get; } = [];

        internal bool SelectorMatched { get; private set; } = true;

        public CertificateArtifactReadback ReadExact(
            CertificateRollbackArtifact artifact,
            CertificateRollbackBinding binding)
        {
            MatchSelector(binding);
            ReadOrder.Add(artifact);
            return _readbacks[artifact].Dequeue();
        }

        public CertificateArtifactRemoval RemoveExact(
            CertificateRollbackArtifact artifact,
            CertificateRollbackBinding binding)
        {
            MatchSelector(binding);
            if (artifact == CertificateRollbackArtifact.CngKey &&
                binding.HasCertificateIdentity)
            {
                SelectorMatched &= string.Equals(
                    binding.ExpectedKeyPublicSha256,
                    new string('a', 64),
                    StringComparison.Ordinal);
            }
            RemoveOrder.Add(artifact);
            return _removals[artifact];
        }

        private void MatchSelector(CertificateRollbackBinding binding)
        {
            SelectorMatched &= string.Equals(binding.RunId, TestRunId, StringComparison.Ordinal) &&
                string.Equals(
                    binding.KeyContainerName,
                    BindingDigests.CertificateKeyContainerName(TestRunId),
                    StringComparison.Ordinal) &&
                binding.ToString() == nameof(CertificateRollbackBinding) &&
                !binding.ToString().Contains(TestRunId, StringComparison.Ordinal);
        }
    }

    private sealed class FakeDriverPackageRollbackProcessSessionFactory(
        IDriverPackageRollbackProcessSession session) :
        IDriverPackageRollbackProcessSessionFactory
    {
        internal int OpenCount { get; private set; }

        internal string? ExpectedPinSetSha256 { get; private set; }

        public ValueTask<IDriverPackageRollbackProcessSession?> OpenAsync(
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            OpenCount++;
            ExpectedPinSetSha256 = expectedPinSetSha256;
            return ValueTask.FromResult<IDriverPackageRollbackProcessSession?>(session);
        }
    }

    private sealed class FakeFinalRestorationPort(FinalRestorationEvidence evidence) :
        IFinalRestorationPort
    {
        internal int CallCount { get; private set; }

        public ValueTask<FinalRestorationEvidence> CollectAsync(
            StoredManifest manifest,
            string? expectedBitLockerVolumeIdentitySha256,
            ReadOnlyMemory<byte> privacyDigestKey,
            CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(manifest);
            cancellationToken.ThrowIfCancellationRequested();
            Require(expectedBitLockerVolumeIdentitySha256 is null ||
                ContractPatterns.IsSha256(
                    expectedBitLockerVolumeIdentitySha256));
            Require(privacyDigestKey.Length == 32);
            CallCount++;
            return ValueTask.FromResult(evidence);
        }
    }

    private sealed class FakeSecurityRestorationPort(
        TestSigningRestorationObservation restoration,
        SecurityRestorationReadback? readback = null,
        Func<string, SecurityRestorationReadback>? readbackFactory = null,
        BitLockerRestorationObservation? bitLockerRestoration = null,
        TestSigningEnablementObservation? testSigningEnablement = null) :
        ISecurityRestorationPort
    {
        internal int RestoreCount { get; private set; }

        internal int ReadbackCount { get; private set; }

        internal int BitLockerRestoreCount { get; private set; }

        internal int TestSigningPrepareCount { get; private set; }

        internal int TestSigningExecuteCount { get; private set; }

        public ValueTask<IPreparedTestSigningEnablement?>
            PrepareTestSigningEnablementAsync(
                ExactTestSigningForwardBinding binding,
                string expectedPinSetSha256,
                CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _ = binding ?? throw new ArgumentNullException(nameof(binding));
            Require(ContractPatterns.IsSha256(expectedPinSetSha256));
            TestSigningPrepareCount++;
            return ValueTask.FromResult<IPreparedTestSigningEnablement?>(
                testSigningEnablement is null
                    ? null
                    : new FakePreparedTestSigningEnablement(
                        this,
                        testSigningEnablement));
        }

        public ValueTask<TestSigningRestorationObservation>
            RestoreTestSigningOnceAsync(
                ExactTestSigningRollbackBinding binding,
                string expectedPinSetSha256,
                CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _ = binding ?? throw new ArgumentNullException(nameof(binding));
            Require(ContractPatterns.IsSha256(expectedPinSetSha256));
            RestoreCount++;
            return ValueTask.FromResult(restoration);
        }

        public ValueTask<BitLockerRestorationObservation> RestoreBitLockerOnceAsync(
            ExactBitLockerRollbackBinding binding,
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _ = binding ?? throw new ArgumentNullException(nameof(binding));
            Require(ContractPatterns.IsSha256(expectedPinSetSha256));
            BitLockerRestoreCount++;
            return ValueTask.FromResult(bitLockerRestoration ?? new(
                BitLockerRestorationInvocation.Succeeded,
                0,
                new string('f', 64)));
        }

        public ValueTask<SecurityRestorationReadback> CollectReadbackAsync(
            string phase,
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(phase is "pre-security" or "bitlocker-suspended" or
                "secure-boot-off" or "testsigning-on" or "testsigning-restored" or
                "secure-boot-on" or "bitlocker-on");
            Require(ContractPatterns.IsSha256(expectedPinSetSha256));
            ReadbackCount++;
            return ValueTask.FromResult(
                readbackFactory?.Invoke(phase) ??
                readback ??
                SecurityRestorationReadback.Unknown);
        }

        private sealed class FakePreparedTestSigningEnablement(
            FakeSecurityRestorationPort owner,
            TestSigningEnablementObservation observation) :
            IPreparedTestSigningEnablement
        {
            private int _executed;

            public ValueTask<TestSigningEnablementObservation> ExecuteOnceAsync(
                CancellationToken cancellationToken)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Require(Interlocked.Exchange(ref _executed, 1) == 0);
                owner.TestSigningExecuteCount++;
                return ValueTask.FromResult(observation);
            }

            public void Dispose()
            {
            }
        }
    }

    private sealed class FakeBitLockerSuspensionPort : IBitLockerSuspensionPort
    {
        private readonly BitLockerSuspensionObservation _observation;
        private readonly BitLockerSuspensionReadback _readback;
        private readonly Action? _beforeExecute;

        internal FakeBitLockerSuspensionPort(
            BitLockerSuspensionObservation? observation = null,
            BitLockerSuspensionReadback? readback = null,
            Action? beforeExecute = null)
        {
            _observation = observation ?? new BitLockerSuspensionObservation(
                BitLockerSuspensionInvocation.Succeeded,
                0,
                new string('b', 64));
            _readback = readback ?? BitLockerSuspensionReadback.Unknown;
            _beforeExecute = beforeExecute;
        }

        internal int SuspendCount { get; private set; }

        internal int ReadbackCount { get; private set; }

        public ValueTask<IPreparedBitLockerSuspension?> PrepareAsync(
            ExactBitLockerForwardBinding binding,
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _ = binding ?? throw new ArgumentNullException(nameof(binding));
            Require(ContractPatterns.IsSha256(expectedPinSetSha256));
            return ValueTask.FromResult<IPreparedBitLockerSuspension?>(
                new Prepared(this));
        }

        public ValueTask<BitLockerSuspensionReadback> ReadBackAsync(
            ExactBitLockerForwardBinding binding,
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _ = binding ?? throw new ArgumentNullException(nameof(binding));
            Require(ContractPatterns.IsSha256(expectedPinSetSha256));
            ReadbackCount++;
            return ValueTask.FromResult(_readback);
        }

        private sealed class Prepared(FakeBitLockerSuspensionPort owner) :
            IPreparedBitLockerSuspension
        {
            public ValueTask<BitLockerSuspensionObservation> ExecuteOnceAsync(
                CancellationToken cancellationToken)
            {
                cancellationToken.ThrowIfCancellationRequested();
                owner._beforeExecute?.Invoke();
                owner.SuspendCount++;
                return ValueTask.FromResult(owner._observation);
            }

            public void Dispose()
            {
            }
        }
    }

    private sealed class FakeSecurityRestorationProcessSessionFactory(
        IEnumerable<ISecurityRestorationProcessSession> sessions) :
        ISecurityRestorationProcessSessionFactory
    {
        private readonly Queue<ISecurityRestorationProcessSession> _sessions =
            new(sessions);

        internal int OpenCount { get; private set; }

        public ValueTask<ISecurityRestorationProcessSession?> OpenAsync(
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(ContractPatterns.IsSha256(expectedPinSetSha256));
            OpenCount++;
            return ValueTask.FromResult<ISecurityRestorationProcessSession?>(
                _sessions.Dequeue());
        }
    }

    private sealed class FakeSecurityRestorationProcessSession(
        byte[] firstPin,
        byte[] secondPin,
        IEnumerable<ProcessExecutionResult> results) :
        ISecurityRestorationProcessSession
    {
        private readonly byte[] _firstPin = firstPin.ToArray();
        private readonly byte[] _secondPin = secondPin.ToArray();
        private readonly Queue<ProcessExecutionResult> _results = new(results);

        internal List<FixedProcessRequest> Requests { get; } = [];

        public byte[] CloneFirstPinSample() => _firstPin.ToArray();

        public byte[] CloneSecondPinSample() => _secondPin.ToArray();

        public ValueTask<ProcessExecutionResult> RunAsync(
            FixedProcessRequest request,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Requests.Add(request);
            return ValueTask.FromResult(_results.Dequeue());
        }

        public void Dispose()
        {
            while (_results.TryDequeue(out ProcessExecutionResult? result))
            {
                result.Dispose();
            }
        }
    }

    private sealed class FakeDriverPackageRollbackProcessSession(
        IEnumerable<ProcessExecutionResult> results) :
        IDriverPackageRollbackProcessSession
    {
        private readonly Queue<ProcessExecutionResult> _results = new(results);

        internal List<FixedProcessRequest> Requests { get; } = [];

        public ValueTask<ProcessExecutionResult> RunAsync(
            FixedProcessRequest request,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Requests.Add(request);
            return ValueTask.FromResult(_results.Dequeue());
        }

        public void Dispose()
        {
            while (_results.TryDequeue(out ProcessExecutionResult? result))
            {
                result.Dispose();
            }
        }
    }

    private sealed class FakeInstalledDriverPackageReader(
        IEnumerable<DriverPackageReadbackState> states) : IInstalledDriverPackageReader
    {
        private readonly Queue<DriverPackageReadbackState> _states = new(states);

        internal int CallCount { get; private set; }

        public InstalledDriverPackageReadback ReadExact(
            string publishedInf,
            string expectedInstalledInfSha256)
        {
            Require(ContractPatterns.IsPublishedInf(publishedInf));
            Require(ContractPatterns.IsSha256(expectedInstalledInfSha256));
            CallCount++;
            return new InstalledDriverPackageReadback(_states.Dequeue());
        }
    }

    private sealed class FakeRootDeviceNativeApi(
        IEnumerable<RootDeviceNativeReadback> readbacks,
        RootDeviceNativeRemoval removal) : IRootDeviceNativeApi
    {
        private readonly Queue<RootDeviceNativeReadback> _readbacks = new(readbacks);

        internal int ReadCount { get; private set; }

        internal int RemoveCount { get; private set; }

        internal bool SelectorMatched { get; private set; } = true;

        public RootDeviceNativeReadback ReadExact(
            string deviceInstanceId,
            string hardwareId)
        {
            ReadCount++;
            MatchSelector(deviceInstanceId, hardwareId);
            return _readbacks.Dequeue();
        }

        public RootDeviceNativeRemoval RemoveExact(
            string deviceInstanceId,
            string hardwareId)
        {
            RemoveCount++;
            MatchSelector(deviceInstanceId, hardwareId);
            return removal;
        }

        private void MatchSelector(string deviceInstanceId, string hardwareId)
        {
            SelectorMatched &= string.Equals(
                deviceInstanceId,
                "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
                    Guid.Parse(TestRunId).ToString("N").ToUpperInvariant(),
                StringComparison.Ordinal) &&
                string.Equals(
                    hardwareId,
                    "Root\\FukaminVirtualAudioCable",
                    StringComparison.Ordinal);
        }
    }

    private sealed class FakeInstallWindowSessionFactory(
        bool rootFailure = false,
        bool packageSelectorMissing = false,
        bool packagePreflightFailure = false,
        bool drainSucceeds = true) :
        IInstallWindowSessionFactory
    {
        internal int OpenCount { get; private set; }

        internal FakeInstallWindowSession? Session { get; private set; }

        public ValueTask<IInstallWindowSession?> OpenAsync(
            ReceiptOperatorFacade receiptAuthority,
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            OpenCount++;
            Require(ContractPatterns.IsSha256(expectedPinSetSha256));
            Require(ProductionProofWorkflowDispatch.Select(
                    receiptAuthority.Verify()).Action ==
                ProductionProofWorkflowAction.RunInstallWindow);
            Session = new FakeInstallWindowSession(
                receiptAuthority,
                rootFailure,
                packageSelectorMissing,
                packagePreflightFailure,
                drainSucceeds);
            return ValueTask.FromResult<IInstallWindowSession?>(Session);
        }
    }

    private sealed class FakeInstallWindowSession(
        ReceiptOperatorFacade receiptAuthority,
        bool rootFailure,
        bool packageSelectorMissing,
        bool packagePreflightFailure,
        bool drainSucceeds) : IInstallWindowSession
    {
        private readonly StoredManifest _manifest = receiptAuthority.ReadManifest();

        internal int StartCount { get; private set; }

        internal int RootCount { get; private set; }

        internal int PackageCount { get; private set; }

        internal int PackagePreflightCount { get; private set; }

        internal int PostProbeCount { get; private set; }

        internal int DiagnosticCount { get; private set; }

        internal int ObserverCompleteCount { get; private set; }

        internal int SelftestCount { get; private set; }

        internal bool AbortCalled { get; private set; }

        public ValueTask<InstallWindowStartEvidenceV2> StartAsync(
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(++StartCount == 1);
            return ValueTask.FromResult(Wvac.ProtectedReceipts.SelfTests
                .InstallWindowStartEvidenceForOperatorSelfTest(_manifest));
        }

        public ValueTask<RootDeviceInstallObservation> CreateRootDeviceOnceAsync(
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(++RootCount == 1);
            return ValueTask.FromResult(new RootDeviceInstallObservation(
                rootFailure
                    ? InstallMutationReadbackState.Unknown
                    : InstallMutationReadbackState.Exact,
                "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
                    Guid.ParseExact(_manifest.RunId, "D").ToString("N")
                        .ToUpperInvariant(),
                new string('a', 64)));
        }

        public ValueTask<DriverPackageInstallObservation>
            InstallDriverPackageOnceAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(++PackageCount == 1);
            ProtectedSignedPackageLease packageLease =
                receiptAuthority.AcquireSignedPackage();
            return ValueTask.FromResult(new DriverPackageInstallObservation(
                packageSelectorMissing
                    ? InstallMutationReadbackState.Unknown
                    : InstallMutationReadbackState.Exact,
                packageSelectorMissing
                    ? null
                    : new InstalledDriverPackageReadbackV2(
                        "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
                            Guid.ParseExact(_manifest.RunId, "D").ToString("N")
                                .ToUpperInvariant(),
                        "oem42.inf",
                        "Fukamin Lab",
                        "VirtualAudioCable.inf",
                        packageLease.InfSha256),
                new string('b', 64),
                packageLease));
        }

        public ValueTask<bool> PreflightPackageCustodyOnceAsync(
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(++PackagePreflightCount == 1);
            return ValueTask.FromResult(!packagePreflightFailure);
        }

        public ValueTask<PostInstallProbeEvidenceV2>
            RunPostInstallProbeOnceAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(++PostProbeCount <= 2);
            return ValueTask.FromResult(Wvac.ProtectedReceipts.SelfTests
                .PostInstallProbeEvidenceForOperatorSelfTest(_manifest));
        }

        public ValueTask<(JsonElement Result, int ExitCode)>
            RunDiagnosticProbeOnceAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(++DiagnosticCount <= 2);
            InstallWindowCompleteEvidenceV2 complete =
                Wvac.ProtectedReceipts.SelfTests
                    .InstallWindowCompleteEvidenceForOperatorSelfTest(_manifest);
            return ValueTask.FromResult((complete.DiagnosticProbeFirst, 0));
        }

        public ValueTask<(JsonElement Ready, JsonElement Final, int ExitCode)>
            CompleteObserverAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(++ObserverCompleteCount == 1);
            InstallWindowCompleteEvidenceV2 complete =
                Wvac.ProtectedReceipts.SelfTests
                    .InstallWindowCompleteEvidenceForOperatorSelfTest(_manifest);
            return ValueTask.FromResult((
                complete.ReadyPublic,
                complete.FinalPublic,
                complete.ProcessExitCode));
        }

        public ValueTask<JsonElement> RunAnalyzerSelftestOnceAsync(
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(++SelftestCount == 1);
            return ValueTask.FromResult(Wvac.ProtectedReceipts.SelfTests
                .InstallWindowCompleteEvidenceForOperatorSelfTest(_manifest)
                .AnalyzerSelftest);
        }

        public ValueTask<bool> AbortAndDrainAsync()
        {
            AbortCalled = true;
            return ValueTask.FromResult(drainSucceeds);
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class FakeTrialSessionFactory(
        bool verifyPass = true,
        bool observerPass = true,
        bool throwOnVerify = false,
        bool drainSucceeds = true,
        Action? beforeReadyReturn = null,
        Action? beforeVerifyReturn = null,
        Action? beforeObserverReturn = null) : ITrialSessionFactory
    {
        internal int OpenCount { get; private set; }

        internal FakeTrialSession? Session { get; private set; }

        public ValueTask<ITrialSession?> OpenAsync(
            ReceiptOperatorFacade receiptAuthority,
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(++OpenCount == 1);
            Require(ContractPatterns.IsSha256(expectedPinSetSha256));
            RecoverySnapshot state = receiptAuthority.Verify();
            Require(state.Phase == nameof(ProductionProofWorkflowPhase.Trials) &&
                state.TrialStep == 0 && state.TrialIndex >= 0 &&
                state.TrialIndex < TrialMatrix.All.Count &&
                ProductionProofWorkflowDispatch.Select(state).Action ==
                    ProductionProofWorkflowAction.RunOneTrial);
            Session = new FakeTrialSession(
                receiptAuthority,
                state.TrialIndex,
                verifyPass,
                observerPass,
                throwOnVerify,
                drainSucceeds,
                beforeReadyReturn,
                beforeVerifyReturn,
                beforeObserverReturn);
            return ValueTask.FromResult<ITrialSession?>(Session);
        }
    }

    private sealed class FakeTrialSession(
        ReceiptOperatorFacade receiptAuthority,
        int trialIndex,
        bool verifyPass,
        bool observerPass,
        bool throwOnVerify,
        bool drainSucceeds,
        Action? beforeReadyReturn,
        Action? beforeVerifyReturn,
        Action? beforeObserverReturn) : ITrialSession
    {
        private readonly StoredManifest _manifest = receiptAuthority.ReadManifest();

        internal int StartCount { get; private set; }

        internal int VerifyCount { get; private set; }

        internal int ObserverCompleteCount { get; private set; }

        internal bool AbortCalled { get; private set; }

        public ValueTask<TrialObserverReadyEvidenceV2> StartObserverAsync(
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(++StartCount == 1);
            TrialObserverReadyEvidenceV2 evidence =
                Wvac.ProtectedReceipts.SelfTests
                    .TrialObserverReadyEvidenceForOperatorSelfTest(
                        _manifest,
                        trialIndex);
            beforeReadyReturn?.Invoke();
            return ValueTask.FromResult(evidence);
        }

        public ValueTask<TrialVerifyEvidenceV2> RunVerifyOnceAsync(
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(++VerifyCount == 1);
            if (throwOnVerify)
            {
                throw new OperatorException(OperatorReason.EvidenceGateFailed);
            }
            TrialVerifyEvidenceV2 evidence = Wvac.ProtectedReceipts.SelfTests
                .TrialVerifyEvidenceForOperatorSelfTest(
                    _manifest,
                    trialIndex,
                    verifyPass);
            beforeVerifyReturn?.Invoke();
            return ValueTask.FromResult(evidence);
        }

        public ValueTask<TrialObserverCompleteEvidenceV2> CompleteObserverAsync(
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Require(++ObserverCompleteCount == 1);
            TrialObserverCompleteEvidenceV2 evidence =
                Wvac.ProtectedReceipts.SelfTests
                    .TrialObserverCompleteEvidenceForOperatorSelfTest(
                        _manifest,
                        trialIndex,
                        observerPass);
            beforeObserverReturn?.Invoke();
            return ValueTask.FromResult(evidence);
        }

        public ValueTask<bool> AbortAndDrainAsync()
        {
            AbortCalled = true;
            return ValueTask.FromResult(drainSucceeds);
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class TempReceiptScope : IDisposable
    {
        private readonly string _top;

        internal TempReceiptScope()
        {
            _top = Path.Combine(
                Path.GetTempPath(),
                $"Wvac.ProofOperator.SelfTest.{Guid.NewGuid():N}");
            RootPath = Path.Combine(_top, "manual");
            Store = new ReceiptStore(RootPath, production: false);
            Facade = ReceiptOperatorFacade.CreateForSelfTest(Store);
        }

        internal string RootPath { get; }

        internal ReceiptStore Store { get; }

        internal ReceiptOperatorFacade Facade { get; }

        internal int RecordCount => Directory.Exists(RootPath)
            ? Directory.GetDirectories(RootPath)
                .SelectMany(static runPath =>
                {
                    string recordsPath = Path.Combine(runPath, "records");
                    return Directory.Exists(recordsPath)
                        ? Directory.GetFiles(recordsPath, "*.json", SearchOption.TopDirectoryOnly)
                        : [];
                })
                .Count()
            : 0;

        public void Dispose()
        {
            if (!Directory.Exists(_top))
            {
                return;
            }

            string tempPrefix = Path.GetFullPath(Path.GetTempPath())
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) +
                Path.DirectorySeparatorChar;
            string full = Path.GetFullPath(_top);
            if (!full.StartsWith(tempPrefix, StringComparison.OrdinalIgnoreCase) ||
                !Path.GetFileName(full).StartsWith(
                    "Wvac.ProofOperator.SelfTest.",
                    StringComparison.Ordinal))
            {
                throw new InvalidOperationException();
            }

            Directory.Delete(full, recursive: true);
            Require(!Directory.Exists(full));
        }
    }
}
