using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Wvac.FirstSoundGateS2;

internal static class WitnessedPreparationCapsuleSelfTests
{
    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        internal DateTimeOffset Now = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }
    private sealed class Fixture : IDisposable
    {
        internal readonly WitnessedProcessSessionSelfTests.Reader Candidate = new(), Process = new();
        internal readonly WitnessedProcessSession Session;
        internal readonly Clock Clock = new(DateTimeOffset.UtcNow);
        internal readonly WitnessedOwnershipAudioFrame Frame = WitnessedOwnershipBridgeSelfTests.Frame();
        internal readonly WitnessedOwnershipPreparation Preparation;
        internal readonly string Run = Guid.NewGuid().ToString("D");
        internal Fixture(RecoveryCardStore store, string root)
        {
            Session = WitnessedProcessSession.PrepareForSoftwareVerification(Path.Combine(root, "candidate-profile"),
                store, new(SelfTests.SourceCommit, SelfTests.SourceTree), Candidate, Process,
                new WitnessedProcessSessionSelfTests.Runner());
            store.Create(RecoveryCard.CreateWitnessed(Payload(Run, Session.PinSetSha256, Frame.Snapshot().Audio)));
            Preparation = Prepare(store);
        }
        internal WitnessedOwnershipPreparation Prepare(RecoveryCardStore store) =>
            WitnessedOwnershipPreparation.ForSoftwareVerification(store, Frame, Clock.Now.AddSeconds(-1),
                Frame, Clock.Now.AddMilliseconds(-100), Session, Clock, Run);
        public void Dispose() => Session.Dispose();
    }
    private static WitnessedRecoveryPayload Payload(string run, string process, WitnessedAudioBaseline audio)
    {
        var tooling = new WitnessedToolingSource(SelfTests.SourceCommit, SelfTests.SourceTree);
        string candidate = WitnessedRecoveryMaterializer.CandidateBinding(tooling), evidence = new('d', 64);
        var pair = WitnessedRecoverySelfTests.Pair();
        pair = pair with { First = pair.First with { Audio = audio }, Second = pair.Second with { Audio = audio } };
        return new(WitnessedRecoveryPayload.PayloadCode, 1, run, tooling.Commit, tooling.Tree,
            WitnessedArtifactCandidateProfile.DriverSourceCommit, WitnessedArtifactCandidateProfile.DriverSourceTree,
            WitnessedArtifactCandidateProfile.ManifestSha256, candidate, process,
            new(evidence, WitnessedRecoveryMaterializer.ScopeBinding(run, tooling.Commit, tooling.Tree, candidate, process, evidence)),
            pair, new PrivatePlannedSelectorsV1 {
                DeviceInstanceId = SelfTests.ExpectedDeviceInstanceId(run), HardwareId = "Root\\FukaminVirtualAudioCable",
                ServiceName = "wvac", CertificateSubject = $"CN=WVAC Test {run}",
                CertificateFriendlyName = $"WVAC Test {run}", CertificateKeyContainerName = "WVAC_Test_Key_" + run.Replace("-", ""),
            });
    }
    private static RecordedOrdinaryPreparation Publish(RecoveryCardStore store, WitnessedPreparationCapsuleStore capsules, Fixture f) =>
        WitnessedPreparationPublisher.PublishForSoftwareVerification(store, capsules, f.Run, f.Preparation, f.Session);

    internal static bool RunIsolated()
    {
        string root = Path.Combine(Path.GetTempPath(), $"wvac-s2-synthetic-{Guid.NewGuid():N}");
        try
        {
            var store = new RecoveryCardStore(root);
            Directory.CreateDirectory(root); ProtectedAcl.ProtectDirectory(root);
            string fixture = Path.Combine(root, "candidate-profile");
            Directory.CreateDirectory(fixture);
            foreach (var file in WitnessedArtifactCandidateProfile.Files)
            {
                string path = Path.Combine(fixture, file.Path);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                if (file.Bytes is not null) File.WriteAllBytes(path, []);
            }
            string audio = Path.Combine(fixture, "tests/live/Wvac.LiveAudio/bin/Release/net10.0-windows10.0.26100.0/win-x64");
            Directory.CreateDirectory(audio);
            foreach (string name in new[] { "Wvac.LiveAudio.exe", "Wvac.LiveAudio.dll" }) File.WriteAllBytes(Path.Combine(audio, name), []);
            Directory.CreateDirectory(WitnessedModuleAssociation.Output(fixture));
            foreach (var descriptor in WitnessedModuleAssociation.SoftwareDescriptors(fixture)) File.WriteAllBytes(descriptor.Path, []);
            return Run(store, root);
        }
        finally { SelfTests.DeleteSyntheticRoot(root); }
    }

    internal static bool Run(RecoveryCardStore store, string root)
    {
        var capsules = WitnessedPreparationCapsuleStore.ForSoftwareVerification(store);
        using (var f = new Fixture(store, root))
        {
            var before = f.Preparation.RecordSamples();
            before.First.Inventory[0] = before.First.Inventory[0] with { State = "Unplugged" };
            before.First.Audio.OrdinaryControls[0] = before.First.Audio.OrdinaryControls[0] with { Volume = 0.01 };
            var saved = Publish(store, capsules, f);
            Require(saved.Matches(f.Frame), "frozen_record");
            Require(SelfTests.RunFreshProcess(root, f.Run, "selftest-preparation-record", "fresh_preparation_record_only"), "fresh_process_record");
            string publicText = Encoding.UTF8.GetString(WitnessedRecoveryCodec.Encode(saved.PublicDetails));
            Require(!f.Frame.EndpointIds.Any(id => publicText.Contains(id, StringComparison.Ordinal)) && publicText.Contains("\"historicalOnly\":true", StringComparison.Ordinal) &&
                publicText.Contains("\"liveAdmission\":false", StringComparison.Ordinal) && publicText.Contains("\"nativeOriginVerified\":false", StringComparison.Ordinal), "no_authority_or_private_output");
            Require(Directory.GetFileSystemEntries(Path.Combine(root, f.Run)).Length == 1 && store.Load(f.Run).IsWitnessed, "v1_single_file_unchanged");
            ExpectFailure(() => Publish(store, capsules, f));
            var card = store.Load(f.Run); card.Begin("security_prepare"); store.Save(card);
            Require(capsules.ReadRecordedForCard(store, f.Run).Matches(f.Frame), "progress_is_not_immutable_payload");
        }
        OriginAndBindings(store, root, capsules);
        Freshness(store, root);
        StorageFailures(store, root);
        StrictReadback(store, root, capsules);
        FrameBoundaries(store);
        ConcurrentPublication(store, root);
        return true;
    }
    private static void OriginAndBindings(RecoveryCardStore store, string root, WitnessedPreparationCapsuleStore capsules)
    {
        using var a = new Fixture(store, root); using var b = new Fixture(store, root);
        Require(a.Session.PinSetSha256 == b.Session.PinSetSha256, "same_digest_fixture");
        ExpectFailure(() => WitnessedPreparationPublisher.PublishForSoftwareVerification(store, capsules, a.Run, a.Preparation, b.Session));
        ExpectFailure(() => WitnessedPreparationPublisher.PublishNative(store, capsules, a.Run, a.Preparation, a.Session));
        ExpectFailure(() => WitnessedPreparationPublisher.PublishForSoftwareVerification(store, capsules, b.Run, a.Preparation, a.Session));
        Require(!File.Exists(capsules.PathForSoftwareVerification(a.Run)) && !File.Exists(capsules.PathForSoftwareVerification(b.Run)), "foreign_origin_and_run_no_record");
        using var c = new Fixture(store, root);
        var altered = Payload(c.Run, new('e', 64), c.Frame.Snapshot().Audio);
        var card = RecoveryCard.CreateWitnessed(altered); store.Save(card);
        ExpectFailure(() => Publish(store, capsules, c));
        using var candidate = WitnessedArtifactCandidate.OpenForSoftwareVerification(Path.Combine(root, "candidate-profile"),
            store, new(SelfTests.SourceCommit, SelfTests.SourceTree), new(SelfTests.SourceCommit, SelfTests.SourceTree), new WitnessedProcessSessionSelfTests.Reader());
        ExpectFailure(() => WitnessedRecoveryMaterializer.MaterializeRecoveryOnly(RecoveryCardStore.Production(), candidate,
            WitnessedRecoverySelfTests.Pair(), new('d', 64), c.Session.PinSetSha256));
    }
    private static void Freshness(RecoveryCardStore store, string root)
    {
        using var stale = new Fixture(store, root);
        stale.Clock.Now = stale.Clock.Now.AddSeconds(119.5); // Only first sample becomes older than two minutes.
        var normal = WitnessedPreparationCapsuleStore.ForSoftwareVerification(store);
        ExpectFailure(() => Publish(store, normal, stale));
        Require(!Directory.Exists(Path.GetDirectoryName(normal.PathForSoftwareVerification(stale.Run))), "first_sample_stale_before_write");
        using var late = new Fixture(store, root);
        var fault = WitnessedPreparationCapsuleStore.ForSoftwareVerification(store, point => {
            if (point == "before_commit") late.Clock.Now = late.Clock.Now.AddMinutes(3);
        });
        ExpectFailure(() => Publish(store, fault, late));
        Require(!File.Exists(fault.PathForSoftwareVerification(late.Run)) &&
            Directory.GetFileSystemEntries(Path.GetDirectoryName(fault.PathForSoftwareVerification(late.Run))!).Length == 0, "precommit_stale_no_temp");
        ExpectFailure(() => WitnessedPreparationPublisher.PublishForSoftwareVerification(store, normal, late.Run, late.Preparation, late.Session));
    }
    private static void StorageFailures(RecoveryCardStore store, string root)
    {
        foreach (string point in new[] { "before_commit", "after_commit", "after_readback" })
        {
            using var f = new Fixture(store, root);
            var fault = WitnessedPreparationCapsuleStore.ForSoftwareVerification(store, observed => {
                if (observed != point) return;
                if (point == "after_readback") f.Candidate.Break();
                else throw new GateS2Exception("synthetic_storage_fault");
            });
            ExpectFailure(() => Publish(store, fault, f));
            string file = fault.PathForSoftwareVerification(f.Run);
            Require(File.Exists(file) == (point != "before_commit") &&
                Directory.GetFiles(Path.GetDirectoryName(file)!, "*.tmp").Length == 0, "partial_or_committed_record_preserved_" + point);
            ExpectFailure(() => Publish(store, fault, f));
            if (point != "after_readback") ExpectFailure(() => WitnessedPreparationPublisher.PublishForSoftwareVerification(
                store, WitnessedPreparationCapsuleStore.ForSoftwareVerification(store), f.Run, f.Prepare(store), f.Session));
            if (point != "before_commit") Require(WitnessedPreparationCapsuleStore.ForSoftwareVerification(store)
                .ReadRecordedForCard(store, f.Run).Matches(f.Frame), "saved_read_only_after_failure_" + point);
        }
        using var revoked = new Fixture(store, root);
        var breakBefore = WitnessedPreparationCapsuleStore.ForSoftwareVerification(store, point => { if (point == "before_commit") revoked.Process.Break(); });
        ExpectFailure(() => Publish(store, breakBefore, revoked));
        Require(!File.Exists(breakBefore.PathForSoftwareVerification(revoked.Run)), "revocation_before_commit");
    }
    private static void StrictReadback(RecoveryCardStore store, string root, WitnessedPreparationCapsuleStore capsules)
    {
        using var f = new Fixture(store, root); _ = Publish(store, capsules, f);
        string path = capsules.PathForSoftwareVerification(f.Run); byte[] original = File.ReadAllBytes(path);
        try
        {
            var envelope = JsonNode.Parse(original)!;
            var encrypted = Convert.FromBase64String(envelope["protectedValue"]!.GetValue<string>());
            var clear = CurrentUserDpapi.Unprotect(encrypted);
            try
            {
                foreach (string field in new[] { "runId", "toolingCommit", "toolingTree", "driverCommit", "driverTree", "manifest", "candidate", "process", "humanScope", "scope", "privatePayloadDigest" })
                {
                    var doc = JsonNode.Parse(clear)!;
                    doc["binding"]![field] = field == "runId" ? Guid.NewGuid().ToString("D") : new string('f', field.EndsWith("Commit", StringComparison.Ordinal) || field.EndsWith("Tree", StringComparison.Ordinal) ? 40 : 64);
                    WriteDocument(envelope, path, doc); ExpectFailure(() => capsules.ReadRecordedForCard(store, f.Run));
                }
                foreach (string fault in new[] { "unknown", "origin", "sample", "time", "audio", "inventory" })
                {
                    var doc = JsonNode.Parse(clear)!;
                    switch (fault) {
                        case "unknown": doc["unexpected"] = true; break;
                        case "origin": doc["captureMode"] = "native_api"; break;
                        case "sample": doc["samples"]!["secondSampleId"] = doc["samples"]!["firstSampleId"]!.DeepClone(); break;
                        case "time": doc["samples"]!["firstCapturedAtUtc"] = "0001-01-01T00:00:00+00:00"; break;
                        case "audio":
                            foreach (string sample in new[] { "first", "second" }) doc["samples"]![sample]!["audio"]!["ordinaryControls"]![0]!["volume"] = 0.001;
                            break;
                        case "inventory": doc["samples"]!["first"]!["inventory"]![0]!["state"] = "Disabled"; break;
                    }
                    WriteDocument(envelope, path, doc); ExpectFailure(() => capsules.ReadRecordedForCard(store, f.Run));
                }
            }
            finally { CryptographicOperations.ZeroMemory(encrypted); CryptographicOperations.ZeroMemory(clear); }
            File.WriteAllBytes(path, Encoding.UTF8.GetBytes("{\"code\":\"x\",\"code\":\"x\"}")); ExpectFailure(() => capsules.ReadRecordedForCard(store, f.Run));
            envelope = JsonNode.Parse(original)!; envelope["protectedValue"] = Convert.ToBase64String(new byte[16]);
            File.WriteAllBytes(path, Encoding.UTF8.GetBytes(envelope.ToJsonString())); ExpectFailure(() => capsules.ReadRecordedForCard(store, f.Run));
            File.WriteAllBytes(path, new byte[256 * 1024 + 1]); ExpectFailure(() => capsules.ReadRecordedForCard(store, f.Run));
            File.WriteAllBytes(path, original);
            var acl = new FileInfo(path).GetAccessControl(); acl.SetAccessRuleProtection(false, true); new FileInfo(path).SetAccessControl(acl);
            ExpectFailure(() => capsules.ReadRecordedForCard(store, f.Run)); ProtectedAcl.ProtectFile(path);
            string extra = Path.Combine(Path.GetDirectoryName(path)!, "synthetic-extra"); File.WriteAllBytes(extra, []);
            ExpectFailure(() => capsules.ReadRecordedForCard(store, f.Run)); File.Delete(extra);
            f.Clock.Now = f.Clock.Now.AddYears(1);
            Require(capsules.ReadRecordedForCard(store, f.Run).Matches(f.Frame), "historical_read_does_not_require_freshness");
        }
        finally { File.WriteAllBytes(path, original); CryptographicOperations.ZeroMemory(original); }
    }
    private static void WriteDocument(JsonNode envelope, string path, JsonNode document)
    {
        byte[] clear = Encoding.UTF8.GetBytes(document.ToJsonString()), encrypted = [];
        try { encrypted = CurrentUserDpapi.Protect(clear); envelope["protectedValue"] = Convert.ToBase64String(encrypted);
            File.WriteAllBytes(path, Encoding.UTF8.GetBytes(envelope.ToJsonString())); }
        finally { CryptographicOperations.ZeroMemory(clear); CryptographicOperations.ZeroMemory(encrypted); }
    }
    private static void FrameBoundaries(RecoveryCardStore store)
    {
        var f = WitnessedOwnershipBridgeSelfTests.Frame().Snapshot(); f.Validate();
        var reordered = f with { Inventory = f.Inventory.Reverse().ToArray(), Audio = new(f.Audio.DefaultRoles.Reverse().ToArray(), f.Audio.OrdinaryControls.Reverse().ToArray()) };
        reordered.Validate(); Require(f.SameState(reordered), "canonical_order");
        var inactiveChanged = f with { Inventory = f.Inventory.Select(x => x.State == "Disabled" ? x with { State = "Unplugged" } : x).ToArray() };
        inactiveChanged.Validate(); Require(!f.SameState(inactiveChanged), "inactive_inventory_retained");
        ExpectFailure(() => (f with { Inventory = [.. f.Inventory, f.Inventory[0]] }).Validate());
        ExpectFailure(() => (f with { Inventory = f.Inventory.Select(x => x.State == "Active" ? x with { Flow = x.Flow == "playback" ? "recording" : "playback" } : x).ToArray() }).Validate());
        ExpectFailure(() => (f with { Audio = f.Audio with { OrdinaryControls = [f.Audio.OrdinaryControls[0]] } }).Validate());
        var now = DateTimeOffset.UtcNow;
        ExpectFailure(() => WitnessedOwnershipPreparation.ForSoftwareVerification(store, WitnessedOwnershipBridgeSelfTests.Frame(), now.AddMinutes(-3), WitnessedOwnershipBridgeSelfTests.Frame(), now.AddSeconds(-1)));
    }
    private static void ConcurrentPublication(RecoveryCardStore store, string root)
    {
        using var f = new Fixture(store, root); var second = f.Prepare(store);
        var capsules = WitnessedPreparationCapsuleStore.ForSoftwareVerification(store);
        int successful = 0, rejected = 0;
        var tasks = new[] { f.Preparation, second }.Select(preparation => Task.Run(() => {
            try { _ = WitnessedPreparationPublisher.PublishForSoftwareVerification(store, capsules, f.Run, preparation, f.Session); Interlocked.Increment(ref successful); }
            catch (GateS2Exception) { Interlocked.Increment(ref rejected); }
        })).ToArray();
        Require(Task.WaitAll(tasks, 30_000) && successful == 1 && rejected == 1 && capsules.ReadRecordedForCard(store, f.Run).Matches(f.Frame), "concurrent_once");
    }
    private static void Require(bool condition, string name) { if (!condition) throw new GateS2Exception("synthetic_preparation_" + name); }
    private static void ExpectFailure(Action action)
    { try { action(); } catch (GateS2Exception) { return; } throw new GateS2Exception("synthetic_preparation_rejection_missing"); }
}
