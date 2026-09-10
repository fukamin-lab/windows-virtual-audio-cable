using System.Buffers.Binary;
using System.Text;

namespace Wvac.FirstSoundSignerProbe;

internal static class ResidualInspectionTests
{
    internal static int Run()
    {
        int count = 0;
        Check(new(), r => r.Presence == "present" && r.Complete && r.CurrentPublicDigest?.Length == 64 &&
            r.HistoricalOwnership == "NOT_PROVEN" && r.Properties.Count == 7);
        Check(new() { KeyStatus = 0x80090016 }, r => r.Presence == "absent" && r.Complete &&
            r.CurrentPublicDigest is null && r.Properties.Count == 0 && r.KeyFreeStatus is null);
        foreach (uint error in new uint[] { 0x80090022, 0x80090009, 0x80090010 })
            Check(new() { KeyStatus = error }, r => r.Presence == "unknown" && !r.Complete &&
                r.NativeStatus == $"0x{error:X8}");
        Check(new() { WrongUsage = true }, r => r.Complete && r.Properties.Single(p => p.Property == "Key Usage")
            is { Expected: 2, Actual: 0, State: "mismatch" });
        Check(new() { AlgorithmBytes = Encoding.Unicode.GetBytes("ECDSA\0") }, r => r.Complete &&
            r.Properties.Single(p => p.Property == "Algorithm Name") is
                { State: "mismatch", ActualText: "ECDSA", ByteLength: 12 });
        Check(new() { AlgorithmBytes = Encoding.Unicode.GetBytes(new string('A', 128) + '\0') }, r =>
            r.Complete && r.Properties.Single(p => p.Property == "Algorithm Name") is
                { State: "mismatch", ActualText.Length: 128, ByteLength: 258 });
        foreach (byte[] malformed in new byte[][]
                 { [], [0], Encoding.Unicode.GetBytes("ECDSA"), Encoding.Unicode.GetBytes("ECDSA\0tail\0"),
                   [0x00, 0xD8, 0, 0], Encoding.Unicode.GetBytes("ECDSA\n\0"),
                   Encoding.Unicode.GetBytes(new string('A', 129) + '\0') })
            Check(new() { AlgorithmBytes = malformed }, r => !r.Complete &&
                r.Properties.Single(p => p.Property == "Algorithm Name") is
                    { State: "invalid_shape", ActualText: null } observation && observation.ByteLength == malformed.Length);
        Check(new() { ReadStatus = 0x80090029 }, r => !r.Complete && r.Presence == "present" &&
            r.Properties.Single(p => p.Property == "Key Usage") is { State: "api_error", NativeStatus: "0x80090029" });
        Check(new() { BadSize = true }, r => !r.Complete && r.Presence == "present" &&
            r.Properties.Any(p => p.State == "invalid_size"));
        Check(new() { BadPublic = true }, r => !r.Complete && r.CurrentPublicDigest is null);
        Check(new() { FreeFails = true }, r => !r.Complete && r.Presence == "present" &&
            r.KeyFreeStatus == "0x80090020" && r.ProviderFreeStatus == "0x80090020");
        Fake blocked = new();
        ResidualResult guard = new ResidualInspection(blocked, () => throw new ProbeFailure("blocked_context")).Run();
        if (guard.Complete || blocked.Opens != 0) throw new Exception("context guard reached provider");
        count++;
        Fake once = new();
        ResidualInspection inspection = new(once, () => { });
        inspection.Run();
        try { inspection.Run(); throw new Exception("repeat accepted"); }
        catch (InvalidOperationException) { count++; }
        if (once.Opens != 1) throw new Exception("repeated provider call");
        return count;

        void Check(Fake fake, Func<ResidualResult, bool> predicate)
        {
            ResidualResult result = new ResidualInspection(fake, () => { }).Run();
            if (!predicate(result) || fake.Opens != 1 || fake.KeyOpens != 1 ||
                !fake.Freed.SequenceEqual(fake.KeyStatus == 0 ? new nint[] { 2, 1 } : new nint[] { 1 }) ||
                fake.Reads != (fake.KeyStatus == 0 ? 6 : 0) || fake.Exports != (fake.KeyStatus == 0 ? 1 : 0))
                throw new Exception("residual synthetic assertion");
            count++;
        }
    }

    private sealed class Fake : IResidualApi
    {
        internal uint KeyStatus, ReadStatus;
        internal bool WrongUsage, BadSize, BadPublic, FreeFails;
        internal byte[] AlgorithmBytes = Encoding.Unicode.GetBytes("ECDSA_P256\0");
        internal int Opens, KeyOpens, Reads, Exports;
        internal List<nint> Freed = [];
        public uint OpenProvider(out nint provider) { Opens++; provider = 1; return 0; }
        public uint OpenKey(nint provider, out nint key) { KeyOpens++; key = KeyStatus == 0 ? 2 : 0; return KeyStatus; }
        public uint Property(nint key, string property, byte[] value, out int size)
        {
            Reads++;
            if (property == "Algorithm Name")
            {
                AlgorithmBytes.CopyTo(value, 0); size = AlgorithmBytes.Length; return 0;
            }
            if (property == "UI Policy")
            {
                BinaryPrimitives.WriteUInt32LittleEndian(value, 1);
                BinaryPrimitives.WriteUInt32LittleEndian(value.AsSpan(4), 2); size = 8; return 0;
            }
            uint numeric = property == "Length" ? 256u : property == "Key Usage" && !WrongUsage ? 2u : 0u;
            BinaryPrimitives.WriteUInt32LittleEndian(value, numeric);
            size = BadSize ? 2049 : 4;
            return property == "Key Usage" ? ReadStatus : 0;
        }
        public uint Export(nint key, byte[] value, out int size)
        {
            Exports++;
            BinaryPrimitives.WriteUInt32LittleEndian(value, 0x31534345);
            BinaryPrimitives.WriteUInt32LittleEndian(value.AsSpan(4), 32);
            size = BadPublic ? 71 : 72; return 0;
        }
        public uint Free(nint handle) { Freed.Add(handle); return FreeFails ? 0x80090020u : 0; }
    }
}
