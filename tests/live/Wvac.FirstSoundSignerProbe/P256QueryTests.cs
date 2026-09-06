namespace Wvac.FirstSoundSignerProbe;

internal static class P256QueryTests
{
    internal static int Run()
    {
        int count = 0;
        Check(new(), r => r.Verdict == "PASS" && r.QueryStatus == "0x00000000", ["guard", "open", "query", "free"]);
        foreach (uint status in new uint[] { 0x80090009, 0x80090029, 0x80090022, 0x80090036, 0x80004005 })
            Check(new() { QueryStatus = status }, r => r.Verdict == "FAIL" &&
                r.QueryStatus == $"0x{status:X8}" && r.Reason == "p256_query_failed",
                ["guard", "open", "query", "free"]);
        Check(new() { OpenStatus = 0x80090009, Handle = 0 }, r =>
            r.OpenStatus == "0x80090009" && !r.QueryAttempted && !r.FreeAttempted && r.QueryStatus is null,
            ["guard", "open"]);
        Check(new() { OpenStatus = 0x80090009 }, r => r.Reason == "provider_open_failed" &&
            !r.QueryAttempted && !r.FreeAttempted, ["guard", "open"]);
        Check(new() { Handle = 0 }, r => r.Reason == "provider_handle_missing" && !r.QueryAttempted,
            ["guard", "open"]);
        Check(new() { FreeStatus = 0x80090026 }, r => r.Verdict == "FAIL" && r.FreeStatus == "0x80090026",
            ["guard", "open", "query", "free"]);
        Check(new() { QueryStatus = 0x80090009, FreeStatus = 0x80090026 }, r =>
            r.Reason == "p256_query_failed" && r.QueryStatus == "0x80090009" && r.FreeStatus == "0x80090026",
            ["guard", "open", "query", "free"]);
        foreach (string point in new[] { "guard", "open", "query", "free" })
        {
            string[] expected = point == "guard" ? ["guard"] : point == "open" ?
                ["guard", "open"] : ["guard", "open", "query", "free"];
            Check(new() { ThrowAt = point }, r => r.Verdict != "PASS" &&
                (point != "guard" || (!r.OpenAttempted && r.Verdict == "NOT_EXECUTED")), expected);
        }
        return count;

        void Check(RecordingApi api, Func<P256QueryResult, bool> predicate, string[] calls)
        {
            P256Query query = new(api, () => api.Step("guard"));
            P256QueryResult result = query.Run();
            if (!predicate(result) || !api.Calls.SequenceEqual(calls) || result.Flags != 0 ||
                result.Provider != "Microsoft Platform Crypto Provider" || result.Algorithm != "ECDSA_P256" ||
                !result.RetryProhibited || result.ProductionAuthority != "NOT_PROVEN")
                throw new Exception("query boundary failed");
            try { query.Run(); throw new Exception("query repeated"); }
            catch (InvalidOperationException) { }
            if (!api.Calls.SequenceEqual(calls)) throw new Exception("repeat reached API");
            count++;
        }
    }

    private sealed class RecordingApi : IP256QueryApi
    {
        internal uint OpenStatus, QueryStatus, FreeStatus;
        internal nint Handle = 123;
        internal string? ThrowAt;
        internal List<string> Calls = [];
        internal void Step(string point)
        {
            Calls.Add(point);
            if (ThrowAt == point) throw new InvalidOperationException();
        }
        public uint Open(out nint handle, string provider, uint flags)
        {
            if (provider != "Microsoft Platform Crypto Provider" || flags != 0)
                throw new Exception("wrong provider arguments");
            handle = Handle;
            Step("open");
            return OpenStatus;
        }
        public uint Query(nint handle, string algorithm, uint flags)
        {
            if (handle != Handle || algorithm != "ECDSA_P256" || flags != 0)
                throw new Exception("wrong query arguments");
            Step("query");
            return QueryStatus;
        }
        public uint Free(nint handle)
        {
            if (handle != Handle) throw new Exception("wrong release handle");
            Step("free");
            return FreeStatus;
        }
    }
}
