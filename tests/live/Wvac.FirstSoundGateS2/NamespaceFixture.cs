using System.Diagnostics;
using System.Text.Json;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

internal sealed record FixtureActionResult(string State, bool? IdentityMatched = null);
internal sealed record FixtureWindowResult(bool BreakBeforeOperation, bool OperationQueued,
    bool OperationCompletedWhileHeld, bool OperationDrainedAfterClose, bool BreakInObservationWindow,
    NamespaceCompletionObservation? Completion, FixtureActionResult Action);
internal interface INamespaceFixtureOperation { Task<FixtureActionResult> Start(); }
internal interface INamespaceFixtureWaiter
{
    bool WaitForBreak(IDirectoryNamespaceLease lease, TimeSpan bound);
    bool WaitForDrain(Task<FixtureActionResult> operation, TimeSpan bound);
}

// No pathname, approval or setter. The fixed native entry supplies only operations over its own root.
internal static class NamespaceFixtureWindow
{
    internal static FixtureWindowResult Observe(IDirectoryNamespaceLease lease,
        INamespaceFixtureOperation? operation, INamespaceFixtureWaiter waiter)
    {
        Task<FixtureActionResult>? pending = null;
        bool before = false, observed = false, held = false;
        NamespaceCompletionObservation? completion = null;
        try
        {
            before = waiter.WaitForBreak(lease, TimeSpan.FromMilliseconds(250));
            if (!before)
            {
                pending = operation?.Start();
                observed = waiter.WaitForBreak(lease, TimeSpan.FromMilliseconds(750));
                held = pending?.IsCompleted == true;
            }
            // Copy before close so close/cancellation cannot be labeled the operation's break.
            completion = lease.Completion;
        }
        finally { lease.Dispose(); }
        bool drained = pending is null || waiter.WaitForDrain(pending, TimeSpan.FromSeconds(2));
        FixtureActionResult action = new(before ? "not_started_baseline_break" : "idle");
        if (pending is not null)
        {
            if (!drained) action = new("drain_uncertain");
            else
            {
                try { action = pending.GetAwaiter().GetResult(); }
                catch (Exception ex) when (ex is not OutOfMemoryException) { action = new("runtime_failure"); }
            }
        }
        return new(before, pending is not null, held, drained, observed, completion, action);
    }
}

// Explicit opt-in, eight fixed cases, self-created regular OS-temp root. No installed-runtime probe.
// The dedicated parent waits for this process to exit, verifies ownership/nonmix/reparse, and cleans it.
internal static class NamespaceFixture
{
    internal const string Command = "namespace-fixture-once";
    internal const string RootPrefix = "wvac-namespace-fixture-";
    internal const string OwnerDomain = "WVAC_NAMESPACE_FIXTURE_V1";
    private static readonly byte[] Seed = [1, 3, 5, 7, 11, 13, 17, 19];
    private enum Case { Idle, DirectoryOpen, DirectoryConfirm, MembershipRead, FileOpen, FileRead, FileConfirm, InsertEntry }
    internal static bool IsCommand(string[] args) => args.SequenceEqual(
        new[] { Command, "--explicit-opt-in" }, StringComparer.Ordinal);

    internal static int Run()
    {
        if (!OperatingSystem.IsWindows()) throw new GateS2Exception("fixture_requires_windows");
        string temp = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath()));
        RequireRegularAncestors(temp);
        string leaf = RootPrefix + Guid.NewGuid().ToString("N");
        string root = Path.Combine(temp, leaf);
        if (Directory.Exists(root) || File.Exists(root)) throw new GateS2Exception("fixture_root_exists");
        Directory.CreateDirectory(root);
        Console.WriteLine(JsonSerializer.Serialize(new { code = OwnerDomain, state = "created", rootLeaf = leaf }));
        Console.Out.Flush(); // Parent retains this creation record even on later failure/timeout.
        RequireRegularAncestors(root);
        using (var ownerFile = new FileStream(Path.Combine(root, "fixture-owner.txt"), FileMode.CreateNew, FileAccess.Write, FileShare.None))
        using (var ownerWriter = new StreamWriter(ownerFile)) ownerWriter.Write(OwnerDomain + "|" + leaf);
        List<object> observations = [];
        bool uncertain = false;
        foreach (Case item in Enum.GetValues<Case>())
        {
            string directory = Path.Combine(root, item.ToString());
            Directory.CreateDirectory(directory);
            RequireRegularAncestors(directory);
            string seed = Path.Combine(directory, "seed.bin");
            WriteNewFile(seed);
            var files = new WindowsFixedFileIdentityReader();
            IFixedFileIdentityLease? held = null;
            IDirectoryNamespaceLease? names = null;
            var timer = Stopwatch.StartNew();
            string phase = "prepare";
            try
            {
                string membership = WindowsFixedFileIdentityReader.ReadWitnessedNamespaceSha256(directory);
                var before = Metadata(seed);
                if (item is Case.DirectoryConfirm or Case.FileConfirm)
                    held = files.OpenVerified(Binding(item == Case.FileConfirm ? seed : directory,
                        item == Case.FileConfirm));
                phase = "acquire";
                names = new WindowsDirectoryNamespaceLeaseFactory().Acquire(directory);
                phase = "observe";
                var owned = names;
                names = null; // Observe owns close; no namespace re-acquisition in a case.
                uncertain = true; // A thrown wait/capture after start cannot prove its operation drained.
                var window = NamespaceFixtureWindow.Observe(owned,
                    item == Case.Idle ? null : new Operation(item, directory, files, held), new Waiter());
                uncertain = !window.OperationDrainedAfterClose;
                if (!uncertain)
                {
                    held?.Dispose(); held = null;
                    var after = Metadata(seed);
                    observations.Add(new { caseName = item.ToString(), phase, elapsedMilliseconds = timer.ElapsedMilliseconds,
                        window, membershipEqual = membership == WindowsFixedFileIdentityReader.ReadWitnessedNamespaceSha256(directory),
                        seedLastAccessChangedAcrossCase = before.Access != after.Access, seedLastWriteChangedAcrossCase = before.Write != after.Write,
                        seedLengthChangedAcrossCase = before.Length != after.Length, seedContentEqual = File.ReadAllBytes(seed).SequenceEqual(Seed) });
                }
                else observations.Add(new { caseName = item.ToString(), phase, window,
                    metadataAfterClose = "not_collected_undrained_operation" });
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                observations.Add(new { caseName = item.ToString(), phase, state = "fixture_case_unavailable",
                    completionStatus = "not_observed", errorClass = ex is OperatorException ? "native_acquisition_rejected" : "runtime_failure" });
            }
            finally
            {
                names?.Dispose();
                // Never release a borrowed identity or touch files while its operation is undrained.
                if (!uncertain) held?.Dispose();
            }
            if (uncertain) break;
        }
        Console.WriteLine(JsonSerializer.Serialize(new { code = OwnerDomain, state = uncertain ? "drain_uncertain" : "observed",
            rootLeaf = leaf, scope = "owned_temp_namespace_fixture", nativeFixtureExecuted = true,
            ownedTempFilesMutated = true, installedRuntimeProbed = false, systemMutated = false,
            liveAdmission = false, actorIdentified = false, cleanupRequiresProcessExit = true,
            continuousStabilityProven = false, observations }));
        return uncertain ? 1 : 0;
    }
    private static FixedBindingPath Binding(string path, bool file) => new("fixture/identity", path,
        file ? FixedBindingPathKind.File : FixedBindingPathKind.Directory);
    private static void WriteNewFile(string path)
    { using FileStream file = new(path, FileMode.CreateNew, FileAccess.Write, FileShare.None); file.Write(Seed); }
    private static (long Access, long Write, long Length) Metadata(string path)
    {
        FileInfo file = new(path); file.Refresh();
        return (file.LastAccessTimeUtc.Ticks, file.LastWriteTimeUtc.Ticks, file.Length);
    }
    private static void RequireRegularAncestors(string path)
    {
        for (DirectoryInfo? item = new(path); item is not null; item = item.Parent)
            if (!item.Exists || (item.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new GateS2Exception("fixture_nonregular_ancestor");
    }
    private sealed class Waiter : INamespaceFixtureWaiter
    {
        public bool WaitForBreak(IDirectoryNamespaceLease lease, TimeSpan bound) =>
            lease.BreakRequested.Wait(bound) || lease.IsBreakRequested;
        public bool WaitForDrain(Task<FixtureActionResult> operation, TimeSpan bound)
        { try { return operation.Wait(bound); } catch (AggregateException) { return operation.IsCompleted; } }
    }
    private sealed class Operation(Case item, string directory, WindowsFixedFileIdentityReader files,
        IFixedFileIdentityLease? held) : INamespaceFixtureOperation
    {
        public Task<FixtureActionResult> Start() => Task.Run(() =>
        {
            try
            {
                switch (item)
                {
                    case Case.DirectoryOpen:
                    case Case.FileOpen:
                        using (files.OpenVerified(Binding(item == Case.FileOpen ? Path.Combine(directory, "seed.bin") : directory,
                            item == Case.FileOpen))) { }
                        break;
                    case Case.DirectoryConfirm:
                    case Case.FileConfirm:
                        return new FixtureActionResult("completed", held!.ConfirmCurrent());
                    case Case.MembershipRead:
                        _ = WindowsFixedFileIdentityReader.ReadWitnessedNamespaceSha256(directory); break;
                    case Case.FileRead:
                        _ = File.ReadAllBytes(Path.Combine(directory, "seed.bin")); break;
                    case Case.InsertEntry:
                        WriteNewFile(Path.Combine(directory, "probe.bin")); break;
                    default: throw new InvalidOperationException();
                }
                return new FixtureActionResult("completed");
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            { return new FixtureActionResult("runtime_failure"); }
        });
    }
}
