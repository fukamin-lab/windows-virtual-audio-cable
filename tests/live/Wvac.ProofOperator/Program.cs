using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        if (DisposableTpmNvProbeApprovalPacketHostV1.IsCommand(args))
        {
            return await DisposableTpmNvProbeApprovalPacketHostV1.RunAsync(
                    Console.OpenStandardOutput(),
                    CancellationToken.None)
                .ConfigureAwait(false);
        }
        if (DisposableTpmNvProbeExecutionHostV1.IsCommand(args))
        {
            return await DisposableTpmNvProbeExecutionHostV1.RunAsync(
                    Console.OpenStandardInput(),
                    Console.OpenStandardOutput(),
                    CancellationToken.None)
                .ConfigureAwait(false);
        }
        if (OwnerApprovalV4ProcessSelfTest.TryHandleInternal(
                args,
                out int approvalSelfTestExitCode))
        {
            return approvalSelfTestExitCode;
        }
        if (NativeProcessSmoke.TryHandleInternal(args, out int internalExitCode))
        {
            return internalExitCode;
        }
        if (NativeProcessSmoke.IsOptInCommand(args))
        {
            return await NativeProcessSmoke.RunOptInAsync(CancellationToken.None)
                .ConfigureAwait(false);
        }

        IProofOperator proofOperator;
        Func<bool> runSelftests;
        try
        {
            (IProofWorkflowDriver workflowDriver,
                IEphemeralProcessSafetyReader processSafetyReader) =
                CreatePreApprovalProductionWiring();
            if (args.SequenceEqual(["selftest"], StringComparer.Ordinal))
            {
                return await CommandLineHost.RunIsolatedSelftestAsync(
                    Console.OpenStandardOutput(),
                    () => SelfTests.Run(workflowDriver, processSafetyReader),
                    CancellationToken.None).ConfigureAwait(false);
            }

            (PinBoundProcessBindingController controller, FixedProcessRunner runner) =
                ProductionProcessBindings.CreateBootstrap();
            var sessionFactory = new ProductionPreflightPinBoundProcessSessionFactory(
                controller,
                runner);
            proofOperator = new ProofOperatorService(
                ReceiptOperatorFacade.CreateProduction(),
                new ProductionPreflightEvidenceCollector(sessionFactory),
                workflowDriver,
                processSafetyReader,
                CreateProductionApprovalAuthority(),
                new ProductionPreapprovalEvidenceCollector(sessionFactory));
            runSelftests = () => SelfTests.Run(workflowDriver, processSafetyReader);
        }
        catch
        {
            proofOperator = new BootstrapFailureProofOperator();
            runSelftests = static () => false;
        }

        return await CommandLineHost.RunAsync(
            args,
            Console.OpenStandardInput(),
            Console.OpenStandardOutput(),
            proofOperator,
            runSelftests,
            requireWindows: true,
            CancellationToken.None).ConfigureAwait(false);
    }

    internal static IApprovalAuthority CreateProductionApprovalAuthority() =>
        ProductionOwnerApprovalAuthorityV4.CreateProduction(
            UnavailableOwnerTrustAdmissionSourceV1.Instance);

    private static (
        IProofWorkflowDriver WorkflowDriver,
        IEphemeralProcessSafetyReader ProcessSafetyReader) CreatePreApprovalProductionWiring()
    {
        var processSafetyState = new ProductionEphemeralProcessSafetyState();
        IProofWorkflowDriver workflowDriver = new ProductionProofWorkflowDriver(
            new ProductionReceiptStoreStepExecutor(processSafetyState));
        IEphemeralProcessSafetyReader processSafetyReader = processSafetyState;
        ProductionWiringGuard.RequirePreApprovalComposition(
            workflowDriver,
            processSafetyReader);
        return (workflowDriver, processSafetyReader);
    }
}

internal sealed class BootstrapFailureProofOperator : IProofOperator
{
    public FailureSafetyState ReadFailureSafetyState() => FailureSafetyState.Unknown;

    public ValueTask<OperatorPublicResult> PreapprovalReadinessAsync(
        PreapprovalReadinessRequest request,
        CancellationToken cancellationToken) =>
        FailAsync("preapproval-readiness", cancellationToken);

    public ValueTask<OperatorPublicResult> PreflightAsync(
        PreflightRequest request,
        CancellationToken cancellationToken) => FailAsync("preflight", cancellationToken);

    public ValueTask<OperatorPublicResult> AdvanceAsync(
        AdvanceRequest request,
        CancellationToken cancellationToken) => FailAsync("advance", cancellationToken);

    public ValueTask<OperatorPublicResult> StatusAsync(
        StatusRequest request,
        CancellationToken cancellationToken) => FailAsync("status", cancellationToken);

    private static ValueTask<OperatorPublicResult> FailAsync(
        string operation,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(new OperatorPublicResult(
            OperatorContract.PublicCode,
            operation,
            Ok: false,
            GatePassed: false,
            ForwardAllowed: false,
            RestorationRequired: true,
            State: "invalid",
            Reason: "internal_failure",
            SystemMutated: true));
    }
}
