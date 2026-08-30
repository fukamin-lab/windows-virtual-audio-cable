using System.Security.Cryptography;

namespace Wvac.ProofOperator;

internal static class CommandLineHost
{
    internal static async Task<int> RunAsync(
        string[] args,
        Stream input,
        Stream output,
        IProofOperator proofOperator,
        Func<bool> runSelftests,
        bool requireWindows,
        CancellationToken cancellationToken)
    {
        string operation = OperationName(args);
        try
        {
            if (args.Length == 1 && string.Equals(args[0], "selftest", StringComparison.Ordinal))
            {
                return await RunIsolatedSelftestAsync(
                    output,
                    runSelftests,
                    cancellationToken).ConfigureAwait(false);
            }

            if (requireWindows && !OperatingSystem.IsWindows())
            {
                throw new OperatorException(OperatorReason.UnsupportedPlatform);
            }

            OperatorPublicResult result;
            if (args.SequenceEqual(
                    ["preapproval-readiness", "--request-stdin"],
                    StringComparer.Ordinal))
            {
                byte[] bytes = StrictJson.ReadBounded(
                    input,
                    OperatorContract.RunRequestMaximumBytes);
                try
                {
                    result = await proofOperator.PreapprovalReadinessAsync(
                        PreapprovalReadinessRequest.Parse(bytes),
                        cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }
            else if (args.SequenceEqual(["preflight", "--request-stdin"], StringComparer.Ordinal))
            {
                byte[] bytes = StrictJson.ReadBounded(
                    input,
                    OperatorContract.PreflightRequestMaximumBytes);
                try
                {
                    using PreflightRequest request = PreflightRequest.Parse(bytes);
                    result = await proofOperator.PreflightAsync(
                        request,
                        cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }
            else if (args.SequenceEqual(["advance", "--request-stdin"], StringComparer.Ordinal))
            {
                byte[] bytes = StrictJson.ReadBounded(input, OperatorContract.RunRequestMaximumBytes);
                try
                {
                    result = await proofOperator.AdvanceAsync(
                        AdvanceRequest.Parse(bytes),
                        cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }
            else if (args.SequenceEqual(["status", "--request-stdin"], StringComparer.Ordinal))
            {
                byte[] bytes = StrictJson.ReadBounded(input, OperatorContract.RunRequestMaximumBytes);
                try
                {
                    result = await proofOperator.StatusAsync(
                        StatusRequest.Parse(bytes),
                        cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }
            else
            {
                throw new OperatorException(OperatorReason.UnsupportedCommand);
            }

            await WriteResultAsync(output, result, cancellationToken).ConfigureAwait(false);
            return result.Ok ? 0 : result.Reason switch
            {
                "invalid_request" or "unsupported_command" => 2,
                "state_unavailable" or "preflight_required" => 3,
                _ => 4,
            };
        }
        catch (OperatorException exception)
        {
            OperatorPublicResult result = Failure(operation, exception.Reason, proofOperator);
            await WriteResultAsync(output, result, CancellationToken.None).ConfigureAwait(false);
            return exception.Reason is OperatorReason.InvalidRequest or OperatorReason.UnsupportedCommand ? 2 : 4;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            OperatorPublicResult result = Failure(
                operation,
                OperatorReason.InternalFailure,
                proofOperator);
            await WriteResultAsync(output, result, CancellationToken.None).ConfigureAwait(false);
            return 4;
        }
        catch
        {
            OperatorPublicResult result = Failure(
                operation,
                OperatorReason.InternalFailure,
                proofOperator);
            await WriteResultAsync(output, result, CancellationToken.None).ConfigureAwait(false);
            return 4;
        }
    }

    internal static async Task<int> RunIsolatedSelftestAsync(
        Stream output,
        Func<bool> runSelftests,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(runSelftests);
        bool passed;
        try
        {
            passed = runSelftests();
        }
        catch
        {
            passed = false;
        }

        await WriteResultAsync(
            output,
            new OperatorPublicResult(
                OperatorContract.PublicCode,
                "selftest",
                passed,
                GatePassed: false,
                ForwardAllowed: false,
                RestorationRequired: false,
                passed ? "selftest_pass" : "selftest_failed",
                passed ? "selftest_pass" : "selftest_failed",
                SystemMutated: false),
            cancellationToken).ConfigureAwait(false);
        return passed ? 0 : 1;
    }

    private static string OperationName(string[] args)
    {
        if (args.Length == 0)
        {
            return "invalid";
        }

        return args[0] switch
        {
            "selftest" => "selftest",
            "preapproval-readiness" => "preapproval-readiness",
            "preflight" => "preflight",
            "advance" => "advance",
            "status" => "status",
            _ => "invalid",
        };
    }

    private static OperatorPublicResult Failure(
        string operation,
        OperatorReason reason,
        IProofOperator proofOperator)
    {
        FailureSafetyState safety = ReadFailureSafetyState(proofOperator);

        return new OperatorPublicResult(
            OperatorContract.PublicCode,
            operation,
            Ok: false,
            GatePassed: false,
            ForwardAllowed: false,
            safety.RestorationRequiredConservatively,
            State: "invalid",
            ProofOperatorService.ReasonName(reason),
            SystemMutated: safety.MutationMayHaveOccurred);
    }

    private static FailureSafetyState ReadFailureSafetyState(IProofOperator proofOperator)
    {
        try
        {
            return proofOperator.ReadFailureSafetyState();
        }
        catch
        {
            return FailureSafetyState.Unknown;
        }
    }

    private static async ValueTask WriteResultAsync(
        Stream output,
        OperatorPublicResult result,
        CancellationToken cancellationToken)
    {
        byte[] bytes = StrictJson.Canonicalize(result.ToJson());
        try
        {
            await output.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
            await output.WriteAsync(new byte[] { (byte)'\n' }, cancellationToken).ConfigureAwait(false);
            await output.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}
