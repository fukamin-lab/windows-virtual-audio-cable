using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Threading;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal static class OwnerApprovalV4ProcessSelfTest
{
    internal const string Command = "--internal-owner-approval-v4-consume";
    internal const string ConsumeMode = "consume";
    internal const string CrashAfterCreateMode = "crash-after-create";
    internal const string LeaseRaceMode = "lease-race";
    internal const string RecoverInitializationMode = "recover-initialization";

    private const string Prefix = "WVAC_OWNER_APPROVAL_V4_SELFTEST_";

    internal static bool TryHandleInternal(string[] args, out int exitCode)
    {
        if (args.Length != 2 ||
            !string.Equals(args[0], Command, StringComparison.Ordinal))
        {
            exitCode = 0;
            return false;
        }
        try
        {
            exitCode = RunChild(args[1]);
        }
        catch (OperatorException exception) when (
            exception.Reason == OperatorReason.ApprovalRequired)
        {
            exitCode = 3;
        }
        catch
        {
            exitCode = 4;
        }
        return true;
    }

    private static int RunChild(string mode)
    {
        if (mode == RecoverInitializationMode)
        {
            return RunRecoveryChild();
        }
        if (mode is not (ConsumeMode or CrashAfterCreateMode or LeaseRaceMode))
        {
            return 4;
        }
        string root = RequireSelfTestRoot(
            RequireEnvironment("ROOT"),
            RequireEnvironment("TEMP_ROOT"));
        string envelopePath = Path.GetFullPath(RequireEnvironment("ENVELOPE"));
        if (!string.Equals(
                Path.GetDirectoryName(envelopePath),
                root,
                StringComparison.OrdinalIgnoreCase))
        {
            return 4;
        }
        OwnerApprovalTrustRootFileV1 trustFile =
            OwnerApprovalTrustRootFileV1.CreateForSelfTest(root);
        DetachedOwnerGrantExpectationV4 expected = new(
            RequireEnvironment("SOURCE_COMMIT"),
            RequireEnvironment("SOURCE_TREE"),
            RequireEnvironment("OBSERVER_COMMIT"),
            RequireEnvironment("OBSERVER_TREE"),
            RequireEnvironment("PIN"),
            RequireEnvironment("PREAPPROVAL"),
            RequireEnvironment("PROOF"));
        DateTimeOffset wall = DateTimeOffset.ParseExact(
            RequireEnvironment("NOW"),
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
        FixedOwnerApprovalClock clock = new(wall);
        PathGuard.RequireNoReparse(envelopePath);
        ProtectedAcl.VerifyFile(envelopePath);
        byte[] envelope = OwnerApprovalTrustRootFileV1.ReadBounded(
            envelopePath,
            64 * 1024);
        try
        {
            VerifiedDetachedOwnerGrantV4 grant =
                new DetachedOwnerGrantVerifierV4(trustFile.Load(), clock)
                    .Verify(envelope, expected);
            using Semaphore ready = Semaphore.OpenExisting(
                RequireEnvironment("READY"));
            using EventWaitHandle start = EventWaitHandle.OpenExisting(
                RequireEnvironment("START"));
            ready.Release();
            if (!start.WaitOne(TimeSpan.FromSeconds(20)))
            {
                return 4;
            }

            OwnerGrantConsumptionStoreV1 store = new(trustFile, clock);
            if (mode == CrashAfterCreateMode)
            {
                store.AfterClaimCreatedForSelfTest = static () =>
                {
                    Process.GetCurrentProcess().Kill(entireProcessTree: false);
                    Thread.Sleep(Timeout.Infinite);
                };
            }
            if (mode == LeaseRaceMode)
            {
                store.AfterClaimFlushedForSelfTest = static () =>
                    SignalAndWait("AFTER_CLAIM_READY", "AFTER_CLAIM_CONTINUE");
            }

            try
            {
                using OwnerApprovalInitializationLeaseV4 lease = store.Consume(grant);
                if (mode == LeaseRaceMode)
                {
                    lease.BeforeInitializationForSelfTest = static () =>
                        SignalAndWait("BEFORE_INIT_READY", "BEFORE_INIT_CONTINUE");
                }
                lease.Redeem(NoopOwnerApprovalInitializationCommitterV4.Instance);
                return mode == CrashAfterCreateMode ? 4 : 0;
            }
            catch (OperatorException exception) when (
                exception.Reason == OperatorReason.ApprovalRequired)
            {
                return 3;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(envelope);
        }
    }

    private static int RunRecoveryChild()
    {
        string root = RequireSelfTestRoot(
            RequireEnvironment("ROOT"),
            RequireEnvironment("TEMP_ROOT"));
        string journalRoot = RequireJournalRoot(
            RequireEnvironment("JOURNAL_ROOT"),
            RequireEnvironment("TEMP_ROOT"));
        DateTimeOffset wall = DateTimeOffset.ParseExact(
            RequireEnvironment("NOW"),
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
        ManifestInput fixture = Wvac.ProtectedReceipts.SelfTests.TestManifestInput();
        ManifestV2.ValidatedPreflightV2 validated =
            ManifestV2.ValidatedPreflightV2.Parse(StrictJson.ToElement(
                new Dictionary<string, object?>
                {
                    ["schema"] = "WVAC_PROTECTED_PREFLIGHT_VALIDATION_REQUEST_V2",
                    ["approvedPinSetSha256"] = fixture.ApprovedPinSetSha256,
                    ["preflightEvidence"] = fixture.PreflightEvidence,
                }));
        ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(
            new ReceiptStore(journalRoot, production: false));
        OwnerApprovalInitializationRecoveryOutcomeV4 outcome =
            new OwnerApprovalProtectedJournalInitializationRecoveryV4(
                facade,
                validated,
                new OwnerGrantConsumptionStoreV1(
                    OwnerApprovalTrustRootFileV1.CreateForSelfTest(root),
                    new FixedOwnerApprovalClock(wall)))
                .RecoverOrCleanup();
        return outcome == OwnerApprovalInitializationRecoveryOutcomeV4.Recovered
            ? 0
            : 5;
    }

    private static void SignalAndWait(string readySuffix, string continueSuffix)
    {
        using EventWaitHandle ready = EventWaitHandle.OpenExisting(
            RequireEnvironment(readySuffix));
        using EventWaitHandle proceed = EventWaitHandle.OpenExisting(
            RequireEnvironment(continueSuffix));
        ready.Set();
        if (!proceed.WaitOne(TimeSpan.FromSeconds(20)))
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
    }

    private static string RequireEnvironment(string suffix) =>
        Environment.GetEnvironmentVariable(Prefix + suffix) is string value &&
        !string.IsNullOrWhiteSpace(value)
            ? value
            : throw new InvalidOperationException();

    private static string RequireSelfTestRoot(string path, string tempRoot)
    {
        string full = Path.GetFullPath(path);
        string temp = Path.GetFullPath(tempRoot).TrimEnd(
            Path.DirectorySeparatorChar,
            Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        if (!full.StartsWith(temp, StringComparison.OrdinalIgnoreCase) ||
            !Path.GetFileName(full).StartsWith(
                "wvac-owner-approval-v4-",
                StringComparison.Ordinal))
        {
            throw new InvalidOperationException();
        }
        return full;
    }

    private static string RequireJournalRoot(string path, string tempRoot)
    {
        string full = Path.GetFullPath(path);
        string temp = Path.GetFullPath(tempRoot).TrimEnd(
            Path.DirectorySeparatorChar,
            Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        string? parent = Path.GetDirectoryName(full);
        if (!full.StartsWith(temp, StringComparison.OrdinalIgnoreCase) ||
            parent is null ||
            !Path.GetFileName(parent).StartsWith(
                "wvac-owner-approval-v4-journal-",
                StringComparison.Ordinal) ||
            !string.Equals(
                Path.GetFileName(full),
                "manual",
                StringComparison.Ordinal))
        {
            throw new InvalidOperationException();
        }
        return full;
    }

    internal static string EnvironmentName(string suffix) => Prefix + suffix;
}

internal sealed class FixedOwnerApprovalClock : IOwnerApprovalClock
{
    private DateTimeOffset _wallUtc;
    private long _timestamp;

    internal FixedOwnerApprovalClock(DateTimeOffset wallUtc, long timestamp = 1_000)
    {
        _wallUtc = wallUtc.ToUniversalTime();
        _timestamp = timestamp;
    }

    internal void Set(DateTimeOffset wallUtc, long timestamp)
    {
        _wallUtc = wallUtc.ToUniversalTime();
        _timestamp = timestamp;
    }

    public OwnerApprovalClockStamp Capture() => new(_wallUtc, _timestamp);

    public TimeSpan GetElapsedTime(long startingTimestamp, long endingTimestamp) =>
        TimeSpan.FromTicks(endingTimestamp - startingTimestamp);
}

internal sealed class NoopOwnerApprovalInitializationCommitterV4 :
    IOwnerApprovalInitializationCommitterV4
{
    internal static readonly NoopOwnerApprovalInitializationCommitterV4 Instance = new();

    private NoopOwnerApprovalInitializationCommitterV4()
    {
    }

    public void CommitProtectedJournalInitialization(
        DurablyConsumedOwnerGrantV4 consumedGrant)
    {
        ArgumentNullException.ThrowIfNull(consumedGrant);
    }
}
