using System.Security.Cryptography;

namespace Wvac.ProtectedReceipts;

internal static class Program
{
    private static int Main(string[] args)
    {
        string operation = OperationName(args);
        ReceiptStore? store = null;
        try
        {
            if (args.Length == 1 && args[0] == "selftest")
            {
                bool passed = SelfTests.Run();
                WriteResult(new PublicResult(
                    ContractConstants.PublicCode,
                    "selftest",
                    passed,
                    ForwardAllowed: false,
                    RestorationRequired: false,
                    passed ? "selftest_pass" : "selftest_failed",
                    passed ? "selftest_pass" : "selftest_failed",
                    ReceiptStoreMutated: false,
                    SystemMutated: false));
                return passed ? 0 : 1;
            }

            if (!OperatingSystem.IsWindows())
            {
                throw new ReceiptException(Reason.UnsupportedPlatform);
            }

            store = ReceiptStore.CreateProduction();
            StoreOutcome outcome;
            if (args.SequenceEqual(["root-absent"], StringComparer.Ordinal))
            {
                outcome = store.VerifyActive();
            }
            else
            {
                throw new ReceiptException(Reason.UnsupportedCommand);
            }

            WriteResult(new PublicResult(
                ContractConstants.PublicCode,
                operation,
                Ok: true,
                outcome.State.ForwardAllowed,
                outcome.State.RestorationRequired,
                outcome.State.PublicState,
                "ok",
                outcome.Mutated,
                SystemMutated: false));
            return 0;
        }
        catch (ReceiptException exception)
        {
            bool activeRun = store?.ConservativeRunExists() == true;
            WriteResult(new PublicResult(
                ContractConstants.PublicCode,
                operation,
                Ok: false,
                ForwardAllowed: false,
                RestorationRequired: activeRun,
                exception.Reason == Reason.RunNotFound ? "not_found" : "invalid",
                ReasonName(exception.Reason),
                exception.ReceiptStoreMutated,
                SystemMutated: false));
            return exception.Reason switch
            {
                Reason.InvalidRequest or Reason.UnsupportedCommand => 2,
                Reason.RunNotFound => 3,
                _ => 4,
            };
        }
        catch
        {
            bool activeRun = store?.ConservativeRunExists() == true;
            WriteResult(new PublicResult(
                ContractConstants.PublicCode,
                operation,
                Ok: false,
                ForwardAllowed: false,
                RestorationRequired: activeRun,
                "invalid",
                "storage_failure",
                ReceiptStoreMutated: false,
                SystemMutated: false));
            return 4;
        }
    }

    private static string OperationName(string[] args)
    {
        if (args.SequenceEqual(["selftest"], StringComparer.Ordinal))
        {
            return "selftest";
        }

        if (args.SequenceEqual(["root-absent"], StringComparer.Ordinal))
        {
            return "root-absent";
        }

        return "invalid";
    }

    private static string ReasonName(Reason reason)
    {
        return reason switch
        {
            Reason.Ok => "ok",
            Reason.SelftestPass => "selftest_pass",
            Reason.SelftestFailed => "selftest_failed",
            Reason.InvalidRequest => "invalid_request",
            Reason.UnsupportedCommand => "unsupported_command",
            Reason.UnsupportedPlatform => "unsupported_platform",
            Reason.RunNotFound => "run_not_found",
            Reason.RunAlreadyExists => "run_already_exists",
            Reason.ConcurrentAccess => "concurrent_access",
            Reason.UnsafeStorage => "unsafe_storage",
            Reason.JournalInvalid => "journal_invalid",
            Reason.TransitionRejected => "transition_rejected",
            Reason.DpapiFailure => "dpapi_failure",
            _ => "storage_failure",
        };
    }

    private static void WriteResult(PublicResult result)
    {
        byte[] bytes = StrictJson.Canonicalize(StrictJson.ToElement(result));
        try
        {
            Stream output = Console.OpenStandardOutput();
            output.Write(bytes);
            output.WriteByte((byte)'\n');
            output.Flush();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}
