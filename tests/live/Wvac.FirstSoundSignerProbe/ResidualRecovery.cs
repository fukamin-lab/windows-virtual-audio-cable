using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Wvac.FirstSoundSignerProbe;

internal sealed record ResidualRecoveryResult(string Schema, string Reason, string PresenceBefore,
    bool TargetMatched, bool DeleteAttempted, string? DeleteStatus, bool DeleteResultRecorded,
    string? KeyFreeStatus, string? ProviderFreeStatus, bool FinalRecordSaved,
    string? FailureStatus, IReadOnlyList<ResidualProperty> Properties, string? CurrentPublicDigest,
    bool RetryProhibited = true, string HistoricalOwnership = "NOT_PROVEN");

internal sealed record ResidualAbsenceResult(string Schema, string Presence, string Reason,
    string? OpenStatus, string? KeyFreeStatus, string? ProviderFreeStatus, bool Complete);

internal interface IResidualRecoveryApi : IResidualApi
{
    uint Delete(nint key);
}

internal interface IResidualRecoveryJournal
{
    void Prepared(string expectedDigest);
    void DeleteStarted();
    void DeleteReturned(uint status);
    void Finished(ResidualRecoveryResult result);
}

// A separately authorized deletion of the CURRENT observed target. It is not a signer retry,
// historical ownership claim, approval issuer, or general key cleanup facility.
internal sealed class ResidualRecovery(IResidualRecoveryApi api, IResidualRecoveryJournal journal,
    Action requireContext)
{
    private int _attempted;

    internal ResidualRecoveryResult Run(string expectedDigest)
    {
        if (Interlocked.Exchange(ref _attempted, 1) != 0) throw new InvalidOperationException();
        nint provider = 0, key = 0;
        bool ownsProvider = false, ownsKey = false, matched = false, deleteAttempted = false;
        bool returnedRecorded = false;
        string presence = "unknown", reason = "not_started";
        string? deleteStatus = null, keyFree = null, providerFree = null, failureStatus = null, currentDigest = null;
        List<ResidualProperty> properties = [];
        try
        {
            RequireDigest(expectedDigest);
            requireContext();
            journal.Prepared(expectedDigest);
            Require(api.OpenProvider(out provider), provider, "provider_open");
            ownsProvider = true;
            uint opened = api.OpenKey(provider, out key);
            if (opened == 0x80090016)
            {
                presence = "absent";
                reason = "current_target_already_absent";
            }
            else
            {
                Require(opened, key, "key_open");
                ownsKey = true;
                presence = "present";
                currentDigest = ResidualInspection.ObserveKey(api, key, properties);
                MatchCurrentTarget(properties, currentDigest, expectedDigest);
                matched = true;
                // This durable intent must succeed before the ONLY native mutation.
                journal.DeleteStarted();
                deleteAttempted = true;
                uint status;
                try { status = api.Delete(key); }
                catch (Exception error) when (error is not OutOfMemoryException)
                {
                    // The mutation might also have freed the handle. Do not reuse that handle.
                    ownsKey = false;
                    keyFree = "unknown";
                    throw new ProbeFailure("delete_outcome_unknown");
                }
                deleteStatus = Hex(status);
                if (status == 0) ownsKey = false; // Successful DeleteKey also frees the key handle.
                journal.DeleteReturned(status); // Preserve API result BEFORE absence observation.
                returnedRecorded = true;
                reason = status == 0 ? "delete_returned_success" : "delete_returned_failure";
            }
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            reason = error is ProbeFailure failure ? failure.Reason : "recovery_record_or_runtime_failure";
            failureStatus = error is ProbeFailure { Status: uint code } ? Hex(code) : null;
        }
        finally
        {
            if (ownsKey) keyFree = Free(api, key);
            if (ownsProvider) providerFree = Free(api, provider);
        }
        ResidualRecoveryResult result = new("WVAC_SIGNER_RESIDUAL_DELETE_V1", reason, presence,
            matched, deleteAttempted, deleteStatus, returnedRecorded, keyFree, providerFree, true,
            failureStatus, properties, currentDigest);
        try { journal.Finished(result); }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            result = result with { FinalRecordSaved = false };
        }
        return result;
    }

    internal static bool ReturnedCleanly(ResidualRecoveryResult result) => result.FinalRecordSaved &&
        result.ProviderFreeStatus == Hex(0) &&
        (result is { PresenceBefore: "absent", DeleteAttempted: false,
             Reason: "current_target_already_absent", KeyFreeStatus: null } ||
         result is { TargetMatched: true, DeleteAttempted: true, DeleteStatus: "0x00000000",
             DeleteResultRecorded: true, Reason: "delete_returned_success", KeyFreeStatus: null });

    internal static void RequireDigest(string value)
    {
        if (value.Length != 64 || !value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f'))
            throw new ProbeFailure("invalid_current_target_digest");
    }

    private static void MatchCurrentTarget(IReadOnlyList<ResidualProperty> properties,
        string? currentDigest, string expectedDigest)
    {
        // These are the actual values observed by diagnostic V2, not relaxed signer policy.
        // Every property and the public digest are read from the SAME handle later deleted.
        if (properties.Count != 7 || currentDigest is null)
            throw new ProbeFailure("current_target_observation_incomplete");
        foreach ((string name, uint expected) in new (string, uint)[]
                 { ("Export Policy", 0), ("Key Usage", 2), ("Key Type", 0), ("Length", 256),
                   ("UI Policy.Version", 1), ("UI Policy.Flags", 2) })
        {
            ResidualProperty? value = properties.SingleOrDefault(p => p.Property == name);
            if (value is null || value.State != "match" || value.Actual != expected || value.NativeStatus is not null)
                throw new ProbeFailure("current_target_property_changed");
        }
        if (properties.SingleOrDefault(p => p.Property == "Algorithm Name") is not
            { State: "mismatch", ActualText: "ECDSA", ByteLength: 12, NativeStatus: null })
            throw new ProbeFailure("current_target_algorithm_changed");
        if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(currentDigest), Convert.FromHexString(expectedDigest)))
            throw new ProbeFailure("current_target_public_digest_changed");
    }

    // Invoked by a separate, fixed child AFTER the delete child has terminated. It does not
    // overwrite the deletion result, inspect other keys, or perform any additional mutation.
    internal static ResidualAbsenceResult ObserveAbsence(IResidualApi api, Action requireContext)
    {
        nint provider = 0, key = 0;
        bool ownsProvider = false, ownsKey = false;
        string presence = "unknown", reason = "not_started";
        string? openStatus = null, keyFree = null, providerFree = null;
        try
        {
            requireContext();
            Require(api.OpenProvider(out provider), provider, "provider_open");
            ownsProvider = true;
            uint status = api.OpenKey(provider, out key);
            openStatus = Hex(status);
            if (status == 0x80090016) { presence = "absent"; reason = "key_not_found"; }
            else
            {
                Require(status, key, "key_open");
                ownsKey = true;
                presence = "present";
                reason = "current_target_present";
            }
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            reason = error is ProbeFailure failure ? failure.Reason : "absence_runtime_failure";
        }
        finally
        {
            if (ownsKey) keyFree = Free(api, key);
            if (ownsProvider) providerFree = Free(api, provider);
        }
        return new("WVAC_SIGNER_RESIDUAL_ABSENCE_V1", presence, reason, openStatus, keyFree,
            providerFree, providerFree == Hex(0) && (presence == "absent" ||
                presence == "present" && keyFree == Hex(0)));
    }

    private static string Free(IResidualApi api, nint handle)
    {
        try { return Hex(api.Free(handle)); }
        catch (Exception error) when (error is not OutOfMemoryException) { return "unknown"; }
    }
    private static string Hex(uint status) => $"0x{status:X8}";
    private static void Require(uint status, nint handle, string reason)
    {
        if (status != 0) throw new ProbeFailure(reason, status);
        if (handle == 0) throw new ProbeFailure(reason + "_missing_handle");
    }
}

internal sealed class ResidualRecoveryNativeApi : IResidualRecoveryApi
{
    private readonly ResidualNativeApi _reader = new();
    public uint OpenProvider(out nint provider) => _reader.OpenProvider(out provider);
    public uint OpenKey(nint provider, out nint key) => _reader.OpenKey(provider, out key);
    public uint Property(nint key, string property, byte[] value, out int size) =>
        _reader.Property(key, property, value, out size);
    public uint Export(nint key, byte[] value, out int size) => _reader.Export(key, value, out size);
    public uint Free(nint handle) => _reader.Free(handle);
    public uint Delete(nint key) => NCryptDeleteKey(key, 0);
    [DllImport("ncrypt.dll")]
    private static extern uint NCryptDeleteKey(nint key, uint flags);
}
