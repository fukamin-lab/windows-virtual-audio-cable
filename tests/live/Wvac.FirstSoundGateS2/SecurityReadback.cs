using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

internal enum SecurityBcdElement { Absent, ExplicitOff, ExplicitOn }

// Untrusted immutable data. Known unsafe states are observations, not admissible recovery baselines.
// Neither this decoder nor a matching pair issues native origin, recovery access or approval.
internal sealed record SecurityReadbackData(DateTimeOffset BootTimeUtc, string VolumeIdentitySha256,
    bool SecureBoot, bool HvciConfigured, bool HvciRunning, bool KmciEnabled, bool KmciStrict,
    bool KmciAudit, bool RuntimeTestSigning, string BitLockerProtection, string BitLockerVolumeStatus,
    string BitLockerLockStatus, int BitLockerEncryptionPercentage, SecurityBcdElement TestSigning,
    SecurityBcdElement NoIntegrityChecks)
{
    public override string ToString() => nameof(SecurityReadbackData);
}

internal static class SecurityReadbackDecoder
{
    internal const int MaximumBytes = 16 * 1024;
    internal const string Code = "WVAC_SECURITY_READBACK_DATA_V1";
    // Contract for a future dedicated getter; the broad WVAC_PRIVATE_SECURITY_READBACK_V1 is not accepted.
    internal static SecurityReadbackData Decode(ReadOnlySpan<byte> input)
    {
        if (input.Length is 0 or > MaximumBytes) throw Invalid();
        byte[] copy = input.ToArray();
        try
        {
            _ = new UTF8Encoding(false, true).GetCharCount(copy);
            using var document = StrictJson.Parse(copy);
            var fields = StrictJson.RequireObject(document.RootElement, "code", "version", "mutatesSystem",
                "bootIdentityReadSucceeded", "bootTimeUtc", "volumeIdentityReadSucceeded", "volumeIdentitySha256",
                "secureBootReadSucceeded", "secureBoot", "hvciReadSucceeded", "hvciConfigured", "hvciRunning",
                "codeIntegrityReadSucceeded", "kmciEnabled", "kmciStrict", "kmciAudit", "runtimeTestSigning",
                "bitLockerReadSucceeded", "bitLockerProtection", "bitLockerVolumeStatus", "bitLockerLockStatus",
                "bitLockerEncryptionPercentage", "bcdReadSucceeded", "testSigning", "noIntegrityChecks");
            StrictJson.RequireLiteral(fields["code"], Code);
            StrictJson.RequireInteger(fields["version"], 1, 1);
            if (StrictJson.RequireBoolean(fields["mutatesSystem"])) throw Invalid();
            foreach (string name in new[] { "bootIdentityReadSucceeded", "volumeIdentityReadSucceeded",
                "secureBootReadSucceeded", "hvciReadSucceeded", "codeIntegrityReadSucceeded",
                "bitLockerReadSucceeded", "bcdReadSucceeded" })
                if (!StrictJson.RequireBoolean(fields[name])) throw Invalid();
            string boot = StrictJson.RequireString(fields["bootTimeUtc"], 28);
            if (!DateTimeOffset.TryParseExact(boot, "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var bootTime) ||
                bootTime == DateTimeOffset.MinValue) throw Invalid();
            return new(bootTime, StrictJson.RequireSha256(fields["volumeIdentitySha256"]),
                StrictJson.RequireBoolean(fields["secureBoot"]), StrictJson.RequireBoolean(fields["hvciConfigured"]),
                StrictJson.RequireBoolean(fields["hvciRunning"]), StrictJson.RequireBoolean(fields["kmciEnabled"]),
                StrictJson.RequireBoolean(fields["kmciStrict"]), StrictJson.RequireBoolean(fields["kmciAudit"]),
                StrictJson.RequireBoolean(fields["runtimeTestSigning"]),
                StrictJson.RequireOneOf(fields["bitLockerProtection"], "on", "off"),
                StrictJson.RequireOneOf(fields["bitLockerVolumeStatus"], "FullyEncrypted", "FullyDecrypted",
                    "EncryptionInProgress", "DecryptionInProgress", "EncryptionPaused", "DecryptionPaused"),
                StrictJson.RequireOneOf(fields["bitLockerLockStatus"], "Unlocked", "Locked"),
                StrictJson.RequireInteger(fields["bitLockerEncryptionPercentage"], 0, 100),
                Bcd(fields["testSigning"]), Bcd(fields["noIntegrityChecks"]));
        }
        catch (Exception ex) when (ex is OperatorException or ArgumentException or InvalidOperationException)
        { throw Invalid(); }
        finally { CryptographicOperations.ZeroMemory(copy); }
    }
    private static SecurityBcdElement Bcd(JsonElement element)
    {
        var fields = StrictJson.RequireObject(element, "present", "value");
        bool present = StrictJson.RequireBoolean(fields["present"]);
        if (!present)
        {
            if (fields["value"].ValueKind != JsonValueKind.Null) throw Invalid();
            return SecurityBcdElement.Absent;
        }
        return StrictJson.RequireBoolean(fields["value"]) ? SecurityBcdElement.ExplicitOn : SecurityBcdElement.ExplicitOff;
    }
    private static GateS2Exception Invalid() => new("security_readback_invalid");
}
