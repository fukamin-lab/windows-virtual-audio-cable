using System.Runtime.InteropServices;

namespace Wvac.FirstSoundSignerProbe;

internal sealed record P256QueryResult(string Schema, string Verdict, string Reason,
    bool OpenAttempted, bool QueryAttempted, bool FreeAttempted,
    string? OpenStatus, string? QueryStatus, string? FreeStatus,
    string Provider, string Algorithm, uint Flags, bool RetryProhibited = true,
    string Scope = "algorithm_query_only", string ProductionAuthority = "NOT_PROVEN");

// Deliberately has no key operations. Tests observe the same arguments sent to the native adapter.
internal interface IP256QueryApi
{
    uint Open(out nint handle, string provider, uint flags);
    uint Query(nint handle, string algorithm, uint flags);
    uint Free(nint handle);
}

internal sealed class P256Query(IP256QueryApi api, Action requireContext)
{
    private int _attempted;

    internal static P256QueryResult RunNative() =>
        new P256Query(new NativeApi(), NativeKey.RequireExecutionContext).Run();

    internal P256QueryResult Run()
    {
        if (Interlocked.Exchange(ref _attempted, 1) != 0) throw new InvalidOperationException();
        nint provider = 0;
        uint? opened = null, queried = null, freed = null;
        bool openAttempted = false, queryAttempted = false, freeAttempted = false;
        string reason = "query_completed";
        try
        {
            requireContext(); // Before any provider API, including on the direct CLI path.
            openAttempted = true;
            opened = api.Open(out provider, Probe.Provider, 0);
            if (opened != 0) reason = "provider_open_failed";
            else if (provider == 0) reason = "provider_handle_missing";
            else
            {
                queryAttempted = true;
                queried = api.Query(provider, "ECDSA_P256", 0);
                if (queried != 0) reason = "p256_query_failed";
            }
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            reason = error is ProbeFailure failure ? failure.Reason : "runtime_failure";
        }
        finally
        {
            // A failed Open has already unloaded the provider; its out value is not owned.
            if (opened == 0 && provider != 0)
            {
                freeAttempted = true;
                try { freed = api.Free(provider); }
                catch (Exception error) when (error is not OutOfMemoryException)
                { if (reason == "query_completed") reason = "provider_free_unknown"; }
                if (freed != 0 && reason == "query_completed") reason = "provider_free_failed";
            }
        }
        bool passed = reason == "query_completed" && opened == 0 && queried == 0 && freed == 0;
        return new("WVAC_P256_QUERY_V1", passed ? "PASS" : openAttempted ? "FAIL" : "NOT_EXECUTED",
            reason, openAttempted, queryAttempted, freeAttempted,
            Hex(opened), Hex(queried), Hex(freed), Probe.Provider, "ECDSA_P256", 0);
    }

    private static string? Hex(uint? status) => status is uint code ? $"0x{code:X8}" : null;

    // SECURITY_STATUS is a 32-bit value. uint preserves every returned bit; no GetLastError lookup.
    private sealed class NativeApi : IP256QueryApi
    {
        public uint Open(out nint handle, string provider, uint flags) =>
            NCryptOpenStorageProvider(out handle, provider, flags);
        public uint Query(nint handle, string algorithm, uint flags) =>
            NCryptIsAlgSupported(handle, algorithm, flags);
        public uint Free(nint handle) => NCryptFreeObject(handle);

        [DllImport("ncrypt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern uint NCryptOpenStorageProvider(out nint handle, string provider, uint flags);
        [DllImport("ncrypt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern uint NCryptIsAlgSupported(nint handle, string algorithm, uint flags);
        [DllImport("ncrypt.dll", ExactSpelling = true)]
        private static extern uint NCryptFreeObject(nint handle);
    }
}
