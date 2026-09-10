using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Wvac.FirstSoundSignerProbe;

internal sealed record ResidualProperty(string Property, uint? Expected, uint? Actual,
    string State, string? NativeStatus = null, string? ActualText = null, int? ByteLength = null);
internal sealed record ResidualResult(string Schema, string Presence, string Reason,
    string? NativeStatus, IReadOnlyList<ResidualProperty> Properties, string? CurrentPublicDigest,
    string? KeyFreeStatus, string? ProviderFreeStatus, bool Complete,
    string HistoricalOwnership = "NOT_PROVEN", bool RetryProhibited = true);

// Read-only current-target observation. No mutation, signing, enumeration or approval issuance.
internal sealed class ResidualInspection(IResidualApi api, Action requireContext)
{
    private int _attempted;
    internal static ResidualResult RunNative() =>
        new ResidualInspection(new ResidualNativeApi(), NativeKey.RequireExecutionContext).Run();

    internal ResidualResult Run()
    {
        if (Interlocked.Exchange(ref _attempted, 1) != 0) throw new InvalidOperationException();
        nint provider = 0, key = 0;
        bool ownsProvider = false, ownsKey = false;
        string presence = "unknown", reason = "not_started";
        string? nativeStatus = null, digest = null, keyFree = null, providerFree = null;
        List<ResidualProperty> properties = [];
        try
        {
            requireContext();
            uint status = api.OpenProvider(out provider);
            Require(status, provider, "provider_open");
            ownsProvider = true;
            status = api.OpenKey(provider, out key);
            nativeStatus = Hex(status);
            if (status == 0x80090016) { presence = "absent"; reason = "key_not_found"; }
            else
            {
                Require(status, key, "key_open");
                ownsKey = true;
                presence = "present";
                reason = "observed_current_target";
                digest = ObserveKey(api, key, properties);
            }
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            reason = error is ProbeFailure failure ? failure.Reason : "inspection_exception";
            nativeStatus = error is ProbeFailure { Status: uint status } ? Hex(status) : null;
        }
        finally
        {
            if (ownsKey) keyFree = Free(key);
            if (ownsProvider) providerFree = Free(provider);
        }
        bool complete = providerFree == Hex(0) && (presence == "absent" ||
            presence == "present" && reason == "observed_current_target" && keyFree == Hex(0) &&
            digest is not null && properties.Count == 7 &&
            properties.All(p => p.State is "match" or "mismatch" or "ECDSA_P256"));
        return new("WVAC_SIGNER_RESIDUAL_INSPECTION_V2", presence, reason, nativeStatus,
            properties, digest, keyFree, providerFree, complete);

        string Free(nint handle)
        {
            try { return Hex(api.Free(handle)); }
            catch (Exception error) when (error is not OutOfMemoryException) { return "unknown"; }
        }
    }

    // Observe an already owned handle without opening or freeing it. Recovery uses this exact
    // reader while keeping the handle alive through target comparison and its one deletion.
    internal static string? ObserveKey(IResidualApi api, nint key, List<ResidualProperty> properties)
    {
        foreach ((string name, uint expected) in new (string, uint)[]
                 { ("Export Policy", 0), ("Key Usage", 2), ("Key Type", 0), ("Length", 256) })
        {
            byte[]? value = Read(name);
            if (value is null) continue;
            if (value.Length != 4) { properties.Add(new(name, expected, null, "invalid_shape", ByteLength: value.Length)); continue; }
            uint actual = BinaryPrimitives.ReadUInt32LittleEndian(value);
            properties.Add(new(name, expected, actual, actual == expected ? "match" : "mismatch"));
        }
        byte[]? algorithm = Read("Algorithm Name");
        if (algorithm is not null) properties.Add(ObserveAlgorithm(algorithm));
        byte[]? ui = Read("UI Policy");
        if (ui is not null)
        {
            if (ui.Length < 8) properties.Add(new("UI Policy.HeaderLength", 8, (uint)ui.Length, "invalid_shape"));
            else
            {
                AddUi("UI Policy.Version", 1, BinaryPrimitives.ReadUInt32LittleEndian(ui));
                AddUi("UI Policy.Flags", 2, BinaryPrimitives.ReadUInt32LittleEndian(ui.AsSpan(4)));
            }
        }
        byte[] blob = new byte[72];
        uint exported = api.Export(key, blob, out int size);
        if (exported != 0) properties.Add(new("CurrentPublicDigest", null, null, "api_error", Hex(exported)));
        else if (size != 72 || BinaryPrimitives.ReadUInt32LittleEndian(blob) != 0x31534345 ||
                 BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(4)) != 32)
            properties.Add(new("CurrentPublicDigest", null, null, "invalid_shape"));
        else return Convert.ToHexStringLower(SHA256.HashData(blob));
        return null;

        byte[]? Read(string name)
        {
            byte[] value = new byte[2048];
            uint status = api.Property(key, name, value, out int size);
            if (status != 0) { properties.Add(new(name, null, null, "api_error", Hex(status))); return null; }
            if (size < 0 || size > value.Length) { properties.Add(new(name, null, null, "invalid_size")); return null; }
            return value[..size];
        }
        void AddUi(string name, uint expected, uint actual) =>
            properties.Add(new(name, expected, actual, actual == expected ? "match" : "mismatch"));
    }
    // Algorithm Name is a terminated Unicode identifier, not necessarily the creation alias.
    // Preserve a bounded, well-formed observation without promoting it to algorithm/authority PASS.
    private static ResidualProperty ObserveAlgorithm(byte[] value)
    {
        const string name = "Algorithm Name";
        if (value.Length is < 4 or > 258 || value.Length % 2 != 0 ||
            value[^2] != 0 || value[^1] != 0)
            return new(name, null, null, "invalid_shape", ByteLength: value.Length);
        try
        {
            string actual = new UnicodeEncoding(false, false, true).GetString(value, 0, value.Length - 2);
            if (actual.Any(char.IsControl))
                return new(name, null, null, "invalid_shape", ByteLength: value.Length);
            return new(name, null, null, actual == "ECDSA_P256" ? "ECDSA_P256" : "mismatch",
                ActualText: actual, ByteLength: value.Length);
        }
        catch (DecoderFallbackException)
        {
            return new(name, null, null, "invalid_shape", ByteLength: value.Length);
        }
    }
    private static string Hex(uint value) => $"0x{value:X8}";
    private static void Require(uint status, nint handle, string reason)
    {
        if (status != 0) throw new ProbeFailure(reason, status);
        if (handle == 0) throw new ProbeFailure(reason + "_missing_handle");
    }
}

internal interface IResidualApi
{
    uint OpenProvider(out nint provider);
    uint OpenKey(nint provider, out nint key);
    uint Property(nint key, string property, byte[] value, out int size);
    uint Export(nint key, byte[] value, out int size);
    uint Free(nint handle);
}

internal sealed class ResidualNativeApi : IResidualApi
{
    public uint OpenProvider(out nint provider) => NCryptOpenStorageProvider(out provider, Probe.Provider, 0);
    public uint OpenKey(nint provider, out nint key) => NCryptOpenKey(provider, out key, Probe.KeyName, 0, NativeKey.Silent);
    public uint Property(nint key, string property, byte[] value, out int size) =>
        NCryptGetProperty(key, property, value, value.Length, out size, NativeKey.Silent);
    public uint Export(nint key, byte[] value, out int size) =>
        NCryptExportKey(key, 0, "ECCPUBLICBLOB", 0, value, value.Length, out size, NativeKey.Silent);
    public uint Free(nint handle) => NCryptFreeObject(handle);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern uint NCryptOpenStorageProvider(out nint provider, string name, uint flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern uint NCryptOpenKey(nint provider, out nint key, string name, uint legacy, uint flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern uint NCryptGetProperty(nint key, string property, byte[] value, int length, out int size, uint flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern uint NCryptExportKey(nint key, nint export, string type, nint parameters,
        byte[] value, int length, out int size, uint flags);
    [DllImport("ncrypt.dll")]
    private static extern uint NCryptFreeObject(nint handle);
}
