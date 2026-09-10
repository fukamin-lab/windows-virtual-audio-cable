using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Wvac.FirstSoundSignerProbe;

internal static class ResidualRecoveryTests
{
    internal static int Run()
    {
        int count = 0;
        Check(new(), new(), r => ResidualRecovery.ReturnedCleanly(r) && r.TargetMatched &&
            r.DeleteAttempted && r.DeleteStatus == "0x00000000" && r.KeyFreeStatus is null);
        Check(new() { KeyStatus = 0x80090016 }, new(), r => ResidualRecovery.ReturnedCleanly(r) &&
            r.PresenceBefore == "absent" && !r.DeleteAttempted);
        foreach (uint status in new uint[] { 0x80090009, 0x80090022, 0x80090036 })
        {
            Check(new() { DeleteStatus = status }, new(), r => !ResidualRecovery.ReturnedCleanly(r) &&
                r.DeleteStatus == $"0x{status:X8}" && r.DeleteResultRecorded && r.KeyFreeStatus == "0x00000000");
            Check(new() { KeyStatus = status }, new(), r => !r.DeleteAttempted && r.PresenceBefore == "unknown" &&
                r.FailureStatus == $"0x{status:X8}");
        }
        foreach (string property in new[] { "Export Policy", "Key Usage", "Key Type", "Length",
                     "UI Policy.Version", "UI Policy.Flags", "Algorithm Name" })
            Check(new() { ChangedProperty = property }, new(), r => !r.DeleteAttempted && !r.TargetMatched &&
                r.Properties.Any(p => p.Property == property && (p.State == "mismatch" || p.ActualText == "ECDSA_P256")));
        Check(new() { ChangedPublic = true }, new(), r => !r.DeleteAttempted &&
            r.Reason == "current_target_public_digest_changed" && r.CurrentPublicDigest is not null);
        Check(new() { BadPublicShape = true }, new(), r => !r.DeleteAttempted &&
            r.Properties.Any(p => p.Property == "CurrentPublicDigest" && p.State == "invalid_shape"));
        Check(new() { BadPropertySize = true }, new(), r => !r.DeleteAttempted &&
            r.Properties.Any(p => p.State == "invalid_size"));
        Check(new() { PropertyError = true }, new(), r => !r.DeleteAttempted &&
            r.Properties.Any(p => p.NativeStatus == "0x80090029"));
        Check(new() { ThrowDelete = true }, new(), r => r.DeleteAttempted && r.DeleteStatus is null &&
            !r.DeleteResultRecorded && r.KeyFreeStatus == "unknown" && !ResidualRecovery.ReturnedCleanly(r));
        Check(new() { FreeError = true }, new(), r => r.DeleteStatus == "0x00000000" &&
            r.ProviderFreeStatus == "0x80090020" && !ResidualRecovery.ReturnedCleanly(r));
        foreach (string stage in new[] { "prepared", "started", "returned", "finished" })
            Check(new(), new() { FailAt = stage }, r => !ResidualRecovery.ReturnedCleanly(r) &&
                r.DeleteAttempted == (stage is "returned" or "finished") &&
                (stage != "returned" || r.DeleteStatus == "0x00000000" && !r.DeleteResultRecorded));
        foreach (string digest in new[] { "", new string('a', 63), new string('A', 64), new string('g', 64) })
        {
            Fake api = new(); Journal journal = new();
            ResidualRecoveryResult result = new ResidualRecovery(api, journal, () => { }).Run(digest);
            Assert(api.Opens == 0 && journal.PreparedCount == 0 && !result.DeleteAttempted);
        }
        {
            Fake api = new(); Journal journal = new();
            ResidualRecoveryResult result = new ResidualRecovery(api, journal,
                () => throw new ProbeFailure("blocked_context")).Run(Fake.ExpectedDigest);
            Assert(api.Opens == 0 && journal.PreparedCount == 0 && !result.DeleteAttempted);
        }
        {
            Fake api = new(); Journal journal = new(); api.Events = journal.Events;
            ResidualRecovery recovery = new(api, journal, () => { });
            recovery.Run(Fake.ExpectedDigest);
            try { recovery.Run(Fake.ExpectedDigest); throw new Exception("repeated delete accepted"); }
            catch (InvalidOperationException) { Assert(api.Deletes == 1); }
        }
        foreach (uint status in new uint[] { 0, 0x80090016, 0x80090009, 0x80090022 })
        {
            Fake api = new() { KeyStatus = status };
            ResidualAbsenceResult result = ResidualRecovery.ObserveAbsence(api, () => { });
            Assert(api.Opens == 1 && api.KeyOpens == 1 && api.Reads == 0 && api.Exports == 0 && api.Deletes == 0 &&
                result.Presence == (status == 0 ? "present" : status == 0x80090016 ? "absent" : "unknown") &&
                result.Complete == (status is 0 or 0x80090016));
        }
        {
            Fake api = new() { KeyStatus = 0x80090016, FreeError = true };
            ResidualAbsenceResult result = ResidualRecovery.ObserveAbsence(api, () => { });
            Assert(result.Presence == "absent" && !result.Complete);
        }
        TestDurableRecord();
        return count;

        void Check(Fake api, Journal journal, Func<ResidualRecoveryResult, bool> predicate)
        {
            api.Events = journal.Events;
            ResidualRecoveryResult result = new ResidualRecovery(api, journal, () => { }).Run(Fake.ExpectedDigest);
            if (!predicate(result) || api.Deletes > 1 || result.HistoricalOwnership != "NOT_PROVEN")
                throw new Exception("residual recovery synthetic assertion");
            if (api.Deletes == 1)
            {
                if (journal.Events.IndexOf("started") >= journal.Events.IndexOf("delete") ||
                    api.KeyOpens != 1 || api.Reads != 6 || api.Exports != 1 ||
                    (api.DeleteStatus == 0 || api.ThrowDelete) && api.Freed.Contains(2))
                    throw new Exception("recovery ownership/order assertion");
                if (!api.ThrowDelete && journal.FailAt != "returned" &&
                    journal.Events.IndexOf("returned") >= journal.Events.IndexOf("free:1"))
                    throw new Exception("delete result must be recorded before provider release");
            }
            count++;
        }
        void Assert(bool condition)
        {
            if (!condition) throw new Exception("residual recovery synthetic assertion");
            count++;
        }
        void TestDurableRecord()
        {
            string root = Path.Combine(Path.GetTempPath(), "wvac-recovery-selftest-" + Guid.NewGuid().ToString("N"));
            try
            {
                using (ResidualRecoveryJournal first = ResidualRecoveryJournal.ForSyntheticRoot(root))
                {
                    first.Prepared(Fake.ExpectedDigest);
                    first.DeleteStarted();
                    first.DeleteReturned(0);
                }
                string[] lines = File.ReadAllLines(Path.Combine(root, "delete-once.jsonl"));
                Assert(lines.Length == 3 && lines[1].Contains("delete_started") && lines[2].Contains("0x00000000"));
                byte[] before = File.ReadAllBytes(Path.Combine(root, "delete-once.jsonl"));
                using ResidualRecoveryJournal second = ResidualRecoveryJournal.ForSyntheticRoot(root);
                try { second.Prepared(Fake.ExpectedDigest); throw new Exception("existing record overwritten"); }
                catch (IOException) { Assert(before.AsSpan().SequenceEqual(File.ReadAllBytes(Path.Combine(root, "delete-once.jsonl")))); }
            }
            finally { if (Directory.Exists(root)) Directory.Delete(root, recursive: true); }
        }
    }

    private sealed class Journal : IResidualRecoveryJournal
    {
        internal string? FailAt;
        internal int PreparedCount;
        internal List<string> Events = [];
        public void Prepared(string expectedDigest) { PreparedCount++; Event("prepared"); }
        public void DeleteStarted() => Event("started");
        public void DeleteReturned(uint status) => Event("returned");
        public void Finished(ResidualRecoveryResult result) => Event("finished");
        private void Event(string value)
        {
            if (FailAt == value) throw new IOException("synthetic write failure");
            Events.Add(value);
        }
    }

    private sealed class Fake : IResidualRecoveryApi
    {
        internal static string ExpectedDigest => Convert.ToHexStringLower(SHA256.HashData(PublicBlob()));
        internal uint KeyStatus, DeleteStatus;
        internal string? ChangedProperty;
        internal bool ChangedPublic, BadPublicShape, BadPropertySize, PropertyError, ThrowDelete, FreeError;
        internal int Opens, KeyOpens, Reads, Exports, Deletes;
        internal List<nint> Freed = [];
        internal List<string> Events = [];
        public uint OpenProvider(out nint provider) { Events.Add("open_provider"); Opens++; provider = 1; return 0; }
        public uint OpenKey(nint provider, out nint key) { Events.Add("open_key"); KeyOpens++; key = KeyStatus == 0 ? 2 : 0; return KeyStatus; }
        public uint Property(nint key, string property, byte[] value, out int size)
        {
            if (key != 2 || Freed.Contains(key)) throw new Exception("wrong or freed key read");
            Reads++; Events.Add("property:" + property);
            if (property == "Algorithm Name")
            {
                byte[] algorithm = Encoding.Unicode.GetBytes(ChangedProperty == property ? "ECDSA_P256\0" : "ECDSA\0");
                algorithm.CopyTo(value, 0); size = algorithm.Length; return 0;
            }
            if (property == "UI Policy")
            {
                BinaryPrimitives.WriteUInt32LittleEndian(value, ChangedProperty == "UI Policy.Version" ? 0u : 1u);
                BinaryPrimitives.WriteUInt32LittleEndian(value.AsSpan(4), ChangedProperty == "UI Policy.Flags" ? 0u : 2u);
                size = 8; return 0;
            }
            uint numeric = property == "Length" ? 256u : property == "Key Usage" ? 2u : 0u;
            BinaryPrimitives.WriteUInt32LittleEndian(value, ChangedProperty == property ? numeric + 1 : numeric);
            size = BadPropertySize ? 2049 : 4;
            return PropertyError && property == "Key Usage" ? 0x80090029u : 0;
        }
        public uint Export(nint key, byte[] value, out int size)
        {
            if (key != 2 || Freed.Contains(key)) throw new Exception("wrong or freed key export");
            Exports++; Events.Add("export");
            byte[] blob = PublicBlob(); if (ChangedPublic) blob[8] = 1;
            blob.CopyTo(value, 0); size = BadPublicShape ? 71 : 72; return 0;
        }
        public uint Delete(nint key)
        {
            if (key != 2 || Freed.Contains(key)) throw new Exception("wrong or freed key deletion");
            Deletes++; Events.Add("delete");
            if (ThrowDelete) throw new InvalidOperationException("synthetic lost result");
            return DeleteStatus;
        }
        public uint Free(nint handle)
        {
            if (Freed.Contains(handle)) throw new Exception("duplicate free");
            Freed.Add(handle); Events.Add("free:" + handle); return FreeError ? 0x80090020u : 0;
        }
        private static byte[] PublicBlob()
        {
            byte[] value = new byte[72];
            BinaryPrimitives.WriteUInt32LittleEndian(value, 0x31534345);
            BinaryPrimitives.WriteUInt32LittleEndian(value.AsSpan(4), 32);
            return value;
        }
    }
}
