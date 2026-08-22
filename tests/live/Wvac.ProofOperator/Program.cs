using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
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
            (PinBoundProcessBindingController controller, FixedProcessRunner runner) =
                ProductionProcessBindings.CreateBootstrap();
            proofOperator = new ProofOperatorService(
                ReceiptOperatorFacade.CreateProduction(),
                new ProductionPreflightEvidenceCollector(
                    new ProductionPreflightPinBoundProcessSessionFactory(controller, runner)),
                new UnavailableProofWorkflowDriver(),
                new UnavailableEphemeralProcessSafetyReader());
            runSelftests = SelfTests.Run;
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
}

internal sealed class BootstrapFailureProofOperator : IProofOperator
{
    public FailureSafetyState ReadFailureSafetyState() => FailureSafetyState.Unknown;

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
