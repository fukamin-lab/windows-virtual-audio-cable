using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

internal static class WitnessedArtifactCandidateSelfTests
{
    internal static bool Run(RecoveryCardStore store, string root)
    {
        string fixture = Path.Combine(root, "candidate-profile");
        Directory.CreateDirectory(fixture);
        foreach (WitnessedCandidateFile file in WitnessedArtifactCandidateProfile.Files)
        {
            string path = Path.Combine(fixture, file.Path);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            if (file.Bytes is not null) File.WriteAllBytes(path, []); // Synthetic names only; fake held hashes below.
        }
        WitnessedToolingSource tooling = new(SelfTests.SourceCommit, SelfTests.SourceTree);
        using (WitnessedArtifactCandidate candidate = Open(new(), tooling, tooling))
        {
            Require(candidate.BindingSha256.Length == 64, "candidate_valid");
            Require(WitnessedArtifactCandidateProfile.Files.Count == 47, "candidate_fixed_count");
        }
        SoftwareNamespaces namespaces = new();
        SoftwareReader directoryReader = new();
        using (WitnessedArtifactCandidate continuous = WitnessedArtifactCandidate.OpenForSoftwareVerification(fixture,
            store, tooling, tooling, new WitnessedCandidateIdentityReader(directoryReader, namespaces)))
        {
            continuous.RequireCurrent();
            _ = continuous.BindingSha256;
            continuous.RequireCurrent();
            Require(namespaces.Acquisitions == 2, "candidate_one_namespace_lease_per_package");
            namespaces.Broken = true;
            ExpectFailure(continuous.RequireCurrent);
            namespaces.Broken = false;
            ExpectFailure(continuous.RequireCurrent);
        }
        Require(namespaces.Disposals == 2 && directoryReader.Leases.All(lease => lease.Disposed),
            "candidate_continuous_custody_cleanup");
        foreach (bool throwOnAcquire in new[] { false, true })
        {
            SoftwareNamespaces failed = new() { Broken = !throwOnAcquire, ThrowOnAcquire = throwOnAcquire };
            SoftwareReader reader = new();
            WitnessedNamespaceDiagnostics diagnostics = new();
            ExpectFailure(() => WitnessedArtifactCandidate.OpenForSoftwareVerification(fixture,
                store, tooling, tooling, new WitnessedCandidateIdentityReader(reader, failed, diagnostics), diagnostics));
            Require(failed.Acquisitions == 1 && failed.Disposals == (throwOnAcquire ? 0 : 1) &&
                reader.Leases.All(lease => lease.Disposed), "candidate_namespace_open_failure_cleanup");
            Require(diagnostics.Observations.Count == (throwOnAcquire ? 0 : 1) && !failed.ReadAfterDispose,
                "candidate_completion_copied_before_dispose");
        }
        foreach (bool directoryChanged in new[] { false, true })
        {
            SoftwareNamespaces held = new();
            SoftwareReader reader = new();
            string foreign = Path.Combine(fixture, "driver/out/package/Release/Package/foreign.bin");
            using (WitnessedArtifactCandidate candidate = WitnessedArtifactCandidate.OpenForSoftwareVerification(fixture,
                store, tooling, tooling, new WitnessedCandidateIdentityReader(reader, held)))
            {
                if (directoryChanged) reader.Broken = true;
                else File.WriteAllBytes(foreign, []);
                ExpectFailure(candidate.RequireCurrent);
                if (directoryChanged) reader.Broken = false;
                else File.Delete(foreign);
                ExpectFailure(candidate.RequireCurrent);
                Require(held.Acquisitions == 2, "candidate_no_namespace_reacquisition_after_loss");
            }
            Require(held.Disposals == 2 && reader.Leases.All(lease => lease.Disposed),
                "candidate_namespace_loss_cleanup");
        }
        SoftwareReader changedTooling = new();
        ExpectFailure(() => Open(changedTooling, tooling, tooling with { Tree = new('3', 40) }));
        Require(changedTooling.Leases.Count == 0, "candidate_tooling_checked_first");
        foreach (string mode in new[] { "hash", "manifest", "length", "missing", "reparse", "wrong_identity", "replacement", "foreign_profile" })
        {
            SoftwareReader reader = new(mode);
            ExpectFailure(() => Open(reader, tooling, tooling));
            Require(reader.Leases.All(lease => lease.Disposed), "candidate_failure_releases_custody");
        }
        string package = Path.Combine(fixture, "driver/out/package/Release/Package");
        string extra = Path.Combine(package, "extra.bin");
        File.WriteAllBytes(extra, []);
        ExpectFailure(() => Open(new(), tooling, tooling));
        File.Delete(extra);
        string missing = Path.Combine(package, "wvac.cat");
        File.Delete(missing);
        ExpectFailure(() => Open(new(), tooling, tooling));
        File.WriteAllBytes(missing, []);
        SoftwareReader late = new();
        using (WitnessedArtifactCandidate candidate = Open(late, tooling, tooling))
        {
            late.Broken = true;
            ExpectFailure(candidate.RequireCurrent);
            late.Broken = false;
            ExpectFailure(candidate.RequireCurrent); // A new observation cannot repair lost custody.
        }
        Require(late.Leases.All(lease => lease.Disposed), "candidate_dispose_all");
        WitnessedArtifactCandidate disposed = Open(new(), tooling, tooling);
        disposed.Dispose();
        ExpectFailure(disposed.RequireCurrent);
        ExpectFailure(() => WitnessedArtifactCandidate.OpenForSoftwareVerification(fixture,
            new RecoveryCardStore(Path.Combine(Path.GetTempPath(), "not-a-synthetic-store")), tooling, tooling, new SoftwareReader()));
        // The independent new candidate profile must not relax the historical card's fixed pins.
        PrivateArtifactSetV1 historical = new()
        {
            InfSha256 = PrivateArtifactSetV1.ExpectedInfSha256,
            SysSha256 = WitnessedArtifactCandidateProfile.Files.Single(file => file.Path == "driver/out/package/Release/Package/wvac.sys").Sha256,
            CatSha256 = WitnessedArtifactCandidateProfile.Files.Single(file => file.Path == "driver/out/package/Release/Package/wvac.cat").Sha256,
        };
        ExpectFailure(historical.Validate);
        return true;

        WitnessedArtifactCandidate Open(SoftwareReader reader, WitnessedToolingSource expected, WitnessedToolingSource observed) =>
            WitnessedArtifactCandidate.OpenForSoftwareVerification(fixture, store, expected, observed, reader);
    }

    private static void ExpectFailure(Action action)
    {
        try { action(); }
        catch (Exception exception) when (exception is GateS2Exception or OperatorException or FileNotFoundException) { return; }
        throw new GateS2Exception("candidate_expected_rejection");
    }

    private static void Require(bool condition, string reason)
    {
        if (!condition) throw new GateS2Exception(reason);
    }

    private sealed class SoftwareNamespaces : IDirectoryNamespaceLeaseFactory
    {
        internal int Acquisitions;
        internal int Disposals;
        internal bool Broken;
        internal bool ThrowOnAcquire;
        internal bool ReadAfterDispose;
        public IDirectoryNamespaceLease Acquire(string path)
        {
            Acquisitions++;
            if (ThrowOnAcquire) throw new GateS2Exception("synthetic_namespace_acquire_failed");
            return new Names(this);
        }
        private sealed class Names(SoftwareNamespaces owner) : IDirectoryNamespaceLease
        {
            private bool _disposed;
            private readonly NamespaceCompletionObservation _completion =
                NamespaceCompletionObservation.FromResult(false, 996, 24, 24, null);
            public NamespaceCompletionObservation? Completion
            {
                get {
                    if (_disposed) { owner.ReadAfterDispose = true; throw new InvalidOperationException(); }
                    return owner.Broken ? _completion : null;
                }
            }
            public Task BreakRequested => Task.Delay(Timeout.Infinite);
            public CancellationToken BreakCancellationToken => CancellationToken.None;
            public bool IsBreakRequested => owner.Broken;
            public void Dispose() { _disposed = true; owner.Disposals++; }
        }
    }
    internal static IFixedFileIdentityReader CreateSoftwareReader() => new SoftwareReader();
    private sealed class SoftwareReader(string mode = "ok") : IFixedFileIdentityReader
    {
        internal List<SoftwareLease> Leases { get; } = [];
        internal bool Broken;
        public IFixedFileIdentityLease OpenVerified(FixedBindingPath binding)
        {
            string sha = new('a', 64);
            long bytes = 0;
            uint attributes = (uint)FileAttributes.Directory;
            if (binding.Kind == FixedBindingPathKind.File)
            {
                WitnessedCandidateFile entry = WitnessedArtifactCandidateProfile.Files.Single(file =>
                    binding.LogicalId == "witnessed-candidate/file/" + file.Path);
                sha = entry.Sha256;
                bytes = entry.Bytes ?? 1;
                attributes = 0;
                if (mode == "missing") throw new FileNotFoundException();
                if (mode is "hash" or "foreign_profile" || (mode == "manifest" && entry.Bytes is null)) sha = new('f', 64);
                if (mode == "length" && entry.Bytes is not null) bytes++;
                if (mode == "reparse") attributes |= (uint)FileAttributes.ReparsePoint;
                if (mode == "replacement") Broken = true;
            }
            else if (binding.Kind == FixedBindingPathKind.ExactDirectoryMembership)
            {
                sha = WindowsFixedFileIdentityReader.ReadExactDirectoryMembership(binding.Path).Sha256;
            }
            FixedFileIdentity identity = new(mode == "wrong_identity" ? "foreign" : binding.LogicalId,
                binding.Kind, 1, 1, bytes, 1, attributes, sha);
            SoftwareLease lease = new(identity, this);
            Leases.Add(lease);
            return lease;
        }
    }

    private sealed class SoftwareLease(FixedFileIdentity identity, SoftwareReader owner) : IFixedFileIdentityLease
    {
        public FixedFileIdentity Identity => identity;
        public Task BreakRequested => Task.Delay(Timeout.Infinite);
        public CancellationToken BreakCancellationToken => CancellationToken.None;
        public bool IsBreakRequested => owner.Broken;
        internal bool Disposed;
        public bool ConfirmCurrent() => !Disposed && !owner.Broken;
        public void Dispose() => Disposed = true;
    }
}
