using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace Wvac.FirstSoundGateS2;

internal sealed record MachineKeyFamilySnapshot(bool ReadSucceeded, int? FamilyKeyCount)
{
    internal object PublicDetails => new
    {
        machineKeyFamilyReadSucceeded = ReadSucceeded,
        machineKeyFamilyCount = FamilyKeyCount,
        provider = "microsoft_software_key_storage_provider",
        scope = "machine_wvac_test_key_family",
        rawKeyNameEmitted = false,
    };
}

internal static partial class MachineKeyFamilyReader
{
    private const string ProviderName = "Microsoft Software Key Storage Provider";
    private const uint MachineKeyFlag = 0x00000020;
    private const uint SilentFlag = 0x00000040;
    private const int Success = 0;
    private const int NoMoreItems = unchecked((int)0x8009002A);

    [GeneratedRegex("^WVAC_Test_Key_[0-9a-f]{32}$", RegexOptions.CultureInvariant)]
    private static partial Regex FamilyPattern();

    internal static MachineKeyFamilySnapshot Read()
    {
        IntPtr provider = IntPtr.Zero;
        IntPtr enumerationState = IntPtr.Zero;
        try
        {
            if (NCryptOpenStorageProvider(out provider, ProviderName, 0) != Success ||
                provider == IntPtr.Zero)
            {
                return new MachineKeyFamilySnapshot(false, null);
            }
            List<string> names = [];
            while (true)
            {
                IntPtr keyNamePointer = IntPtr.Zero;
                int status = NCryptEnumKeys(provider, null, out keyNamePointer,
                    ref enumerationState, MachineKeyFlag | SilentFlag);
                if (status == NoMoreItems) break;
                if (status != Success || keyNamePointer == IntPtr.Zero)
                {
                    return new MachineKeyFamilySnapshot(false, null);
                }
                try
                {
                    NativeKeyName native = Marshal.PtrToStructure<NativeKeyName>(keyNamePointer);
                    string? name = Marshal.PtrToStringUni(native.Name);
                    if (name is null) return new MachineKeyFamilySnapshot(false, null);
                    names.Add(name);
                }
                finally
                {
                    _ = NCryptFreeBuffer(keyNamePointer);
                }
            }
            return new MachineKeyFamilySnapshot(true, CountFamilyNames(names));
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return new MachineKeyFamilySnapshot(false, null);
        }
        finally
        {
            if (enumerationState != IntPtr.Zero) _ = NCryptFreeBuffer(enumerationState);
            if (provider != IntPtr.Zero) _ = NCryptFreeObject(provider);
        }
    }

    internal static int CountFamilyNames(IEnumerable<string> names) =>
        names.Count(name => name is not null && FamilyPattern().IsMatch(name));

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct NativeKeyName
    {
        internal readonly IntPtr Name;
        internal readonly IntPtr AlgorithmId;
        internal readonly uint LegacyKeySpec;
        internal readonly uint Flags;
    }

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptOpenStorageProvider(out IntPtr provider,
        string providerName, uint flags);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptEnumKeys(IntPtr provider, string? scope,
        out IntPtr keyName, ref IntPtr enumerationState, uint flags);

    [DllImport("ncrypt.dll")]
    private static extern int NCryptFreeBuffer(IntPtr buffer);

    [DllImport("ncrypt.dll")]
    private static extern int NCryptFreeObject(IntPtr handle);
}
