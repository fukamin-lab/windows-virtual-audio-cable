using System.Security.Cryptography;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

internal static class WitnessedSecurityCustodySelfTests
{
    internal static bool RunIsolated()
    {
        string root = Path.Combine(Path.GetTempPath(), "wvac-s2-synthetic-" + Guid.NewGuid().ToString("N"));
        try { Directory.CreateDirectory(root); ProtectedAcl.ProtectDirectory(root); return Run(new RecoveryCardStore(root), root); }
        catch (Exception error) when (error is not GateS2Exception and not OutOfMemoryException)
        { throw new GateS2Exception("security_custody_selftest_" + error.GetType().Name.ToLowerInvariant()); }
        finally { SelfTests.DeleteSyntheticRoot(root); }
    }
    internal static string Fixture(string root, string name)
    {
        string project = Path.Combine(root, "security-custody-" + name), windows = Path.Combine(project, "software-windows");
        void File(string path, byte[]? bytes = null)
        { Directory.CreateDirectory(Path.GetDirectoryName(path)!); System.IO.File.WriteAllBytes(path, bytes ?? [1, 2]); }
        foreach (var path in SecurityGetterSourceContract.ProjectFiles) File(Path.Combine(project, path));
        File(Path.Combine(project, "out/security-readback-native/Release/Wvac.SecurityReadback.Native.dll"), WitnessedModuleAssociationSelfTests.SecurityHelperBytes(name));
        foreach (var path in new[] { "tools/security-readback/SecurityReadbackNative.cs", "tools/Build-WvacSecurityReadbackNative.ps1" }) File(Path.Combine(project, path));
        foreach (var path in SecurityGetterSourceContract.WindowsFiles) File(Path.Combine(windows, path));
        File(Path.Combine(windows, "System32/WindowsPowerShell/v1.0/powershell.exe.config"), System.Text.Encoding.UTF8.GetBytes("<configuration><runtime><AppContextSwitchOverrides value='fixture=true'/></runtime></configuration>"));
        File(Path.Combine(windows, "Microsoft.NET/Framework64/v4.0.30319/mscorlib.dll"),
            WitnessedSecurityManifestGraphSelfTests.Bytes("mscorlib", version: new Version(4, 0, 0, 0)));
        File(Path.Combine(windows, "System32/mi.dll"));
        File(Path.Combine(windows, "Microsoft.NET/Framework64/v4.0.30319/Config/machine.config"), System.Text.Encoding.UTF8.GetBytes("<configuration/>"));
        Directory.CreateDirectory(Path.Combine(windows, "Microsoft.NET/assembly/GAC_64"));
        foreach (var family in WitnessedSecurityCatalog.GacFamilies)
            File(Path.Combine(windows, "Microsoft.NET/assembly/GAC_MSIL", family, "v4.0_1.0.0.0__fixture", family + ".dll"),
                WitnessedSecurityManifestGraphSelfTests.Bytes(family, references: [WitnessedSecurityManifestGraphSelfTests.CoreReference]));
        Directory.CreateDirectory(Path.Combine(windows, "assembly/NativeImages_v4.0.30319_64"));
        return project;
    }
    internal static bool Run(RecoveryCardStore store, string root)
    {
        var path = Fixture(root, "good"); var reader = new Reader();
        RunNamespaceTests(store, root);
        WitnessedSecurityManifestGraphSelfTests.Run(store, root);
        WitnessedSecurityLoaderInputsSelfTests.Run(store, root);
        WitnessedSecurityPublisherPolicyInputsSelfTests.Run(store, root);
        using (var owner = WitnessedSecurityCustodySession.ForSoftwareVerification(path, store, reader))
        {
            using var borrow = owner.BorrowForRead(); var summary = borrow.Publish();
            Require(summary.FileCount > 20 && summary.NamespaceCount > 10 && summary.Unresolved.Count > 0 &&
                owner.IsCurrentReadback(summary), "partial_held_inputs");
            using var foreign = WitnessedSecurityCustodySession.ForSoftwareVerification(path, store, new Reader());
            using var other = foreign.BorrowForRead(); var sameDigest = other.Publish();
            Require(summary.BindingSha256 == sameDigest.BindingSha256 && !foreign.IsCurrentReadback(summary), "same_digest_foreign_owner");
            Require(!owner.IsCurrentReadback(new(owner, summary.BindingSha256, 0, 0)), "caller_summary_not_issued");
            using var fabricatedBorrow = new WitnessedSecurityCustodySession.ReadBorrow(owner);
            Denied(() => fabricatedBorrow.Publish());
            Require(reader.Leases.All(x => !x.Disposed), "forged_borrow_cannot_release_real_borrow");
            owner.Dispose(); owner.Dispose();
            Require(reader.Leases.All(x => !x.Disposed), "dispose_defers_while_borrowed");
            Denied(() => borrow.Publish()); borrow.Dispose();
            Require(reader.Leases.All(x => x.Disposed) && reader.Disposals.SequenceEqual(reader.Leases.Select(x => x.Number).Reverse()), "reverse_release_once");
        }
        foreach (var mode in new[] { "open_throw", "identity", "hash", "reparse", "namespace_insert", "already_broken",
            "helper_name", "helper_empty_mvid", "helper_netmodule", "helper_multiple", "graph_break", "read_throw", "read_hash" })
        {
            var fixture = Fixture(root, mode); var bad = new Reader(mode);
            Denied(() => WitnessedSecurityCustodySession.ForSoftwareVerification(fixture, store, bad));
            Require(bad.Leases.All(x => x.Disposed) && bad.Disposals.SequenceEqual(bad.Leases.Select(x => x.Number).Reverse()), "partial_acquire_cleanup_" + mode);
        }
        foreach (var mode in new[] { "read_throw", "read_hash",
            "late_break", "reentrant_dispose", "reentrant_earlier_break" })
        {
            var fixture = Fixture(root, mode); var bad = new Reader();
            using var owner = WitnessedSecurityCustodySession.ForSoftwareVerification(fixture, store, bad);
            using var borrow = owner.BorrowForRead();
            bad.Mode = mode; bad.Action = mode == "reentrant_dispose" ? owner.Dispose : () => bad.Leases[0].Break();
            Denied(() => borrow.Publish());
            Require(bad.Leases.All(x => !x.Disposed) && !bad.DisposedDuringConfirm, "read_failure_keeps_borrow_" + mode);
            Denied(() => owner.BorrowForRead()); borrow.Dispose();
            Require(bad.Leases.All(x => x.Disposed), "read_failure_terminal_release_" + mode);
        }
        foreach (var mode in new[] { "extra_version", "missing_version", "other_architecture", "file_limit", "directory_limit", "cache_is_file" })
        {
            var fixture = Fixture(root, mode);
            string family = Path.Combine(fixture, "software-windows/Microsoft.NET/assembly/GAC_MSIL", WitnessedSecurityCatalog.GacFamilies[0]);
            string version = Directory.GetDirectories(family).Single();
            if (mode == "extra_version") Directory.CreateDirectory(Path.Combine(family, "v4.0_2.0.0.0__fixture"));
            if (mode == "missing_version") System.IO.File.Delete(Path.Combine(version, WitnessedSecurityCatalog.GacFamilies[0] + ".dll"));
            if (mode == "other_architecture") Directory.CreateDirectory(Path.Combine(fixture, "software-windows/Microsoft.NET/assembly/GAC_64", WitnessedSecurityCatalog.GacFamilies[0]));
            if (mode == "file_limit") for (int n = 0; n < 513; n++) System.IO.File.WriteAllBytes(Path.Combine(version, "f" + n + ".dll"), []);
            if (mode == "directory_limit") for (int n = 0; n < 129; n++) Directory.CreateDirectory(Path.Combine(version, "d" + n));
            if (mode == "cache_is_file")
            {
                string cache = Path.Combine(fixture, "software-windows/assembly/NativeImages_v4.0.30319_64");
                Directory.Delete(cache); System.IO.File.WriteAllBytes(cache, []);
            }
            var bad = new Reader(); Denied(() => WitnessedSecurityCustodySession.ForSoftwareVerification(fixture, store, bad));
            Require(bad.Leases.All(x => x.Disposed), "unsupported_catalog_cleanup_" + mode);
        }
        var cleanupReader = new Reader();
        var cleanupOwner = WitnessedSecurityCustodySession.ForSoftwareVerification(Fixture(root, "cleanup_failure"), store, cleanupReader);
        cleanupReader.Mode = "dispose_throw";
        Denied(cleanupOwner.Dispose); cleanupOwner.Dispose();
        Require(cleanupReader.Disposals.SequenceEqual(cleanupReader.Leases.Select(x => x.Number).Reverse()), "cleanup_continues_after_error_once");
        var concurrentReader = new Reader();
        using (var concurrentOwner = WitnessedSecurityCustodySession.ForSoftwareVerification(
            Fixture(root, "concurrent_notification"), store, concurrentReader))
        {
            concurrentReader.Mode = "dispose_concurrent_notification";
            concurrentOwner.Dispose();
            Require(concurrentReader.NotificationCompleted && concurrentReader.Leases.All(x => x.Disposed),
                "notification_does_not_wait_for_owner_dispose_lock");
        }
        var notificationReader = new Reader();
        using (var notificationOwner = WitnessedSecurityCustodySession.ForSoftwareVerification(
            Fixture(root, "notification"), store, notificationReader))
        {
            notificationReader.Leases[0].Break();
            Require(notificationReader.Leases.All(x => !x.Disposed) && !notificationReader.DisposedDuringNotification,
                "notification_only_revokes_no_release");
            Denied(() => notificationOwner.BorrowForRead());
            notificationOwner.Dispose();
            Require(notificationReader.Leases.All(x => x.Disposed), "notification_release_after_return");
        }
        foreach (string mode in new[] { "reentrant_borrow_dispose", "read_borrow_dispose", "read_owner_and_borrow_dispose" })
        {
            var bad = new Reader();
            using var owner = WitnessedSecurityCustodySession.ForSoftwareVerification(Fixture(root, mode), store, bad);
            using var borrow = owner.BorrowForRead();
            bad.Mode = mode;
            bad.Action = () => { borrow.Dispose(); if (mode == "read_owner_and_borrow_dispose") owner.Dispose(); };
            Denied(() => borrow.Publish());
            Require(!bad.DisposedDuringConfirm && !bad.DisposedDuringRead && bad.Leases.All(x => x.Disposed),
                "closed_borrow_never_publishes_or_releases_mid_read_" + mode);
            Denied(() => owner.BorrowForRead());
        }
        Require(!typeof(IFixedProcessRunner).IsAssignableFrom(typeof(WitnessedSecurityCustodySession)) &&
            !typeof(IFixedProcessBindingVerifier).IsAssignableFrom(typeof(WitnessedSecurityCustodySession)) &&
            !typeof(IFixedProcessLocationResolver).IsAssignableFrom(typeof(WitnessedSecurityCustodySession)) &&
            !typeof(ISoftwareSecurityReadbackPort).IsAssignableFrom(typeof(WitnessedSecurityCustodySession)), "no_execution_or_issuer_type");
        return true;
    }
    private static void RunNamespaceTests(RecoveryCardStore store, string root)
    {
        string path = Path.Combine(root, "security-large-namespace"); Directory.CreateDirectory(path);
        string empty = WitnessedSecurityCatalog.NamespaceSha256(path);
        for (int n = 0; n < 600; n++) System.IO.File.WriteAllBytes(Path.Combine(path, "f" + n), []);
        string digest = WitnessedSecurityCatalog.NamespaceSha256(path);
        Require(digest != empty, "empty_large_namespace_domains");
        var files = new Reader(); var names = new Namespaces();
        var reader = WitnessedCandidateIdentityReader.ForSecurityInputSoftwareVerification(root, store, files, names);
        using (var held = reader.OpenVerified(new("security/namespace/test", path, FixedBindingPathKind.ExactDirectoryMembership, digest)))
        {
            Require(held.ConfirmCurrent() && held.ConfirmCurrent() && names.Acquisitions == 1 && names.Disposals == 0,
                "large_namespace_revalidates_same_lease");
            System.IO.File.WriteAllBytes(Path.Combine(path, "inserted"), []);
            Require(!held.ConfirmCurrent() && !held.ConfirmCurrent() && names.Acquisitions == 1, "namespace_insertion_permanently_rejected");
        }
        Require(names.Disposals == 1 && files.Leases.All(x => x.Disposed), "namespace_release_once");
        for (int n = 600; n < 8192; n++) System.IO.File.WriteAllBytes(Path.Combine(path, "f" + n), []);
        Denied(() => WitnessedSecurityCatalog.NamespaceSha256(path));
    }
    private sealed class Namespaces : IDirectoryNamespaceLeaseFactory
    {
        internal int Acquisitions, Disposals;
        public IDirectoryNamespaceLease Acquire(string path) { Acquisitions++; return new Namespace(this); }
        private sealed class Namespace(Namespaces owner) : IDirectoryNamespaceLease
        {
            private static readonly Task Never = new TaskCompletionSource().Task;
            private bool _disposed;
            public Task BreakRequested => Never;
            public CancellationToken BreakCancellationToken => CancellationToken.None;
            public bool IsBreakRequested => false;
            public void Dispose() { if (_disposed) return; _disposed = true; owner.Disposals++; }
        }
    }
    internal sealed class Reader(string mode = "ok") : IFixedFileIdentityReader
    {
        internal string Mode = mode;
        internal Action? Action;
        internal readonly List<Lease> Leases = [];
        internal readonly List<int> Disposals = [];
        internal int PolicyReads;
        internal bool DisposedDuringConfirm, DisposedDuringRead, DisposedDuringNotification, Notifying, NotificationCompleted;
        public IFixedFileIdentityLease OpenVerified(FixedBindingPath path)
        {
            if (Mode == "open_throw" && Leases.Count == 3) throw new IOException();
            var lease = new Lease(this, path, Leases.Count + 1); Leases.Add(lease);
            if (Mode == "namespace_insert") { Mode = "ok"; System.IO.File.WriteAllBytes(Path.Combine(path.Path, "foreign.bin"), []); }
            if (Mode == "already_broken") lease.Break();
            return lease;
        }
    }
    internal sealed class Lease : IFixedFileContentLease
    {
        private static readonly Task Never = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously).Task;
        private readonly Reader _reader;
        private readonly FixedBindingPath _path;
        private readonly CancellationTokenSource _break = new();
        internal readonly int Number;
        internal bool Disposed;
        public FixedFileIdentity Identity { get; }
        internal Lease(Reader reader, FixedBindingPath path, int number)
        {
            _reader = reader; _path = path; Number = number;
            bool file = path.Kind == FixedBindingPathKind.File;
            string hash = file ? RecoveryCard.Sha256Hex(System.IO.File.ReadAllBytes(path.Path)) : path.ExpectedMembershipSha256 ?? new string('0', 64);
            Identity = new(reader.Mode == "identity" ? "wrong" : path.LogicalId, path.Kind, 1, (ulong)number,
                file ? new FileInfo(path.Path).Length : 0, 1, (uint)(file ? FileAttributes.Normal : FileAttributes.Directory) |
                (reader.Mode == "reparse" ? (uint)FileAttributes.ReparsePoint : 0), reader.Mode == "hash" ? "invalid" : hash);
        }
        public Task BreakRequested => _break.IsCancellationRequested ? Task.CompletedTask : Never;
        public CancellationToken BreakCancellationToken => _break.Token;
        public bool IsBreakRequested => _break.IsCancellationRequested;
        internal void Break()
        { _reader.Notifying = true; try { _break.Cancel(); } finally { _reader.Notifying = false; } }
        public bool ConfirmCurrent()
        {
            if (_reader.Mode is "reentrant_dispose" or "reentrant_earlier_break" or "reentrant_borrow_dispose" && Number == _reader.Leases.Count)
            {
                _reader.Mode = "ok"; _reader.Action!();
                _reader.DisposedDuringConfirm |= _reader.Leases.Any(x => x.Disposed);
            }
            if (_reader.Mode == "late_break") { _reader.Mode = "ok"; Break(); }
            if (Disposed || IsBreakRequested) return false;
            return _path.Kind is FixedBindingPathKind.File or FixedBindingPathKind.Directory ||
                WitnessedSecurityCatalog.NamespaceSha256(_path.Path) == Identity.Sha256;
        }
        public byte[] ReadVerifiedFileBytes(int maximumBytes)
        {
            if (Path.GetFileName(_path.Path) == "publisher.config")
            {
                _reader.PolicyReads++;
                if (_reader.Mode == "policy_break") _reader.Leases[0].Break();
                if (_reader.Mode == "policy_read_throw") throw new IOException();
                if (_reader.Mode == "policy_read_hash") return [9];
            }
            if (_path.Path.EndsWith(".config", StringComparison.Ordinal))
            {
                if (_reader.Mode == "loader_break") _reader.Leases[0].Break();
                if (_reader.Mode == "loader_read_throw") throw new IOException();
                if (_reader.Mode == "loader_read_hash") return [9];
            }
            if (_reader.Mode == "graph_break") _reader.Leases[0].Break();
            if (_reader.Mode is "read_borrow_dispose" or "read_owner_and_borrow_dispose")
            {
                _reader.Action!(); _reader.DisposedDuringRead |= _reader.Leases.Any(x => x.Disposed);
            }
            if (_reader.Mode == "read_throw") throw new IOException();
            if (_reader.Mode == "read_hash") return [9];
            return System.IO.File.ReadAllBytes(_path.Path);
        }
        public void Dispose()
        {
            _reader.DisposedDuringNotification |= _reader.Notifying;
            if (_reader.Mode == "dispose_concurrent_notification" && Number == _reader.Leases.Count)
            {
                var notification = Task.Run(Break);
                _reader.NotificationCompleted = notification.Wait(TimeSpan.FromSeconds(2));
                if (!_reader.NotificationCompleted) throw new IOException();
            }
            if (Disposed) return; Disposed = true; _reader.Disposals.Add(Number); _break.Dispose();
            if (_reader.Mode == "dispose_throw" && Number == _reader.Leases.Count) throw new IOException();
        }
    }
    private static void Require(bool condition, string reason) { if (!condition) throw new GateS2Exception(reason); }
    private static void Denied(Action action) { try { action(); } catch { return; } throw new GateS2Exception("expected_security_custody_failure"); }
}
