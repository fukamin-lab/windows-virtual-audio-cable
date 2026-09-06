using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace Wvac.FirstSoundSignerProbe;

internal sealed class NativeKey(nint window) : IProbeBackend, IDisposable
{
    internal const uint Silent = 0x40;
    private nint _provider;
    private nint _key;
    private string? _publicDigest;
    private bool _deleteAttempted;
    private bool _childExitUnknown;
    public bool OwnsKey => _key != 0;
    public bool CreationAttempted { get; private set; }

    internal static bool IsExecutionContextAllowed(bool windows, bool x64, bool elevated) =>
        windows && x64 && !elevated;

    internal static void RequireExecutionContext()
    {
        if (!OperatingSystem.IsWindows()) throw new ProbeFailure("requires_non_elevated_windows_x64");
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        if (!IsExecutionContextAllowed(true, RuntimeInformation.ProcessArchitecture == Architecture.X64,
                new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)))
            throw new ProbeFailure("requires_non_elevated_windows_x64");
    }

    public void Preflight()
    {
        RequireExecutionContext();
        Check(Api.NCryptOpenStorageProvider(out _provider, Probe.Provider, 0), "provider_open");
        if ((ReadDword(_provider, "Impl Type") & 1) == 0)
            throw new ProbeFailure("hardware_provider_not_confirmed");
        Check(Api.NCryptIsAlgSupported(_provider, "ECDSA_P256", 0), "p256_support");
        if (!IsAbsent()) throw new ProbeFailure("existing_key_no_overwrite_no_cleanup");
    }

    public bool IsAbsent()
    {
        uint status = Api.NCryptOpenKey(_provider, out nint found, Probe.KeyName, 0, Silent);
        if (found != 0) Api.NCryptFreeObject(found);
        if (status == 0) return false;
        if (status == 0x80090016) return true; // NCryptOpenKey: NTE_BAD_KEYSET only.
        throw new ProbeFailure("exact_key_absence_unknown", status);
    }

    public void Create()
    {
        CreationAttempted = true;
        uint status = Api.NCryptCreatePersistedKey(_provider, out nint created,
            "ECDSA_P256", Probe.KeyName, 0, 0); // CurrentUser; never OVERWRITE or MACHINE.
        if (status != 0)
        {
            if (created != 0) Api.NCryptFreeObject(created);
            throw new ProbeFailure("key_create", status);
        }
        if (created == 0) throw new ProbeFailure("key_create_missing_handle");
        _key = created;
    }

    public void Configure()
    {
        Set(_key, "Export Policy", BitConverter.GetBytes(0u));
        Set(_key, "Key Usage", BitConverter.GetBytes(2u));
        UiPolicy policy = new()
        {
            Version = 1, Flags = 2,
            CreationTitle = "WVAC signing capability probe — temporary key",
            FriendlyName = Probe.KeyName,
            Description = "Synthetic challenge only. No WVAC execution approval.",
        };
        nint buffer = Marshal.AllocHGlobal(Marshal.SizeOf<UiPolicy>());
        try
        {
            Marshal.StructureToPtr(policy, buffer, false);
            Check(Api.NCryptSetUiPolicy(_key, "UI Policy", buffer,
                Marshal.SizeOf<UiPolicy>(), 0), "ui_policy_set");
        }
        finally
        {
            Marshal.DestroyStructure<UiPolicy>(buffer);
            Marshal.FreeHGlobal(buffer);
        }
        SetWindow(_key, window);
    }

    public void FinalizeKey() => Check(Api.NCryptFinalizeKey(_key, 0), "key_finalize");

    public void ReadBack()
    {
        // Preserve the first mismatching property and its non-secret numeric values.
        // The order, strict expectations, and first-failure stop are unchanged.
        RequireDword("Export Policy", 0, ReadDword(_key, "Export Policy"));
        RequireDword("Key Usage", 2, ReadDword(_key, "Key Usage"));
        RequireDword("Key Type", 0, ReadDword(_key, "Key Type"));
        RequireDword("Length", 256, ReadDword(_key, "Length"));
        RequireUiPolicy(Get(_key, "UI Policy"));
        _publicDigest = Convert.ToHexStringLower(SHA256.HashData(ExportPublic(_key)));
    }

    // Pure checks shared by the native path and synthetic tests; no provider access.
    internal static void RequireDword(string property, uint expected, uint actual,
        string reason = "key_policy_readback_mismatch")
    {
        if (actual != expected)
            throw new ProbeFailure(reason, propertyFailure: new(property, expected, actual));
    }

    internal static void RequireUiPolicy(byte[] ui)
    {
        if (ui.Length < 8)
            throw new ProbeFailure("ui_policy_readback_mismatch",
                propertyFailure: new("UI Policy.HeaderLength", 8, (uint)ui.Length));
        RequireDword("UI Policy.Version", 1, BinaryPrimitives.ReadUInt32LittleEndian(ui),
            "ui_policy_readback_mismatch");
        RequireDword("UI Policy.Flags", 2, BinaryPrimitives.ReadUInt32LittleEndian(ui.AsSpan(4)),
            "ui_policy_readback_mismatch");
    }

    public SignResult SignInFreshProcess(SignStage stage)
    {
        try { return ChildProcess.Run(stage, _publicDigest ?? throw new ProbeFailure("public_key_missing")); }
        catch (ProbeFailure failure) when (failure.Reason == "child_exit_unknown")
        {
            _childExitUnknown = true;
            throw;
        }
    }

    public void DeleteOwnedKey()
    {
        if (_key == 0 || _deleteAttempted) throw new ProbeFailure("owned_delete_rejected");
        if (_childExitUnknown) throw new ProbeFailure("child_exit_unknown");
        _deleteAttempted = true;
        // The original successful creation handle stays owned until this one delete.
        // Never reopen by name to delete, retry deletion, or remove a colliding key.
        // Source-only candidate: this provider rejected SILENT with NTE_BAD_FLAGS.
        // Zero is documented, but can show UI and is NOT a proven cleanup on this machine.
        // A new reviewed scope is required; never use this as a name-based recovery path.
        uint status = Api.NCryptDeleteKey(_key, 0);
        if (status == 0) _key = 0; // Delete also frees the handle on success.
        Check(status, "owned_key_delete");
    }

    internal static SignResult SignOnce(SignStage stage, string expectedDigest, nint parentWindow)
    {
        RequireExecutionContext();
        nint provider = 0;
        nint key = 0;
        byte[] signature = new byte[64];
        bool matched = false;
        try
        {
            Check(Api.NCryptOpenStorageProvider(out provider, Probe.Provider, 0), "child_provider_open");
            Check(Api.NCryptOpenKey(provider, out key, Probe.KeyName, 0, Silent), "child_key_open");
            byte[] publicBlob = ExportPublic(key);
            matched = Convert.ToHexStringLower(SHA256.HashData(publicBlob)) == expectedDigest;
            if (!matched) throw new ProbeFailure("child_key_mismatch");
            bool silent = stage is SignStage.SilentBefore or SignStage.SilentAfter;
            if (!silent)
            {
                SetWindow(key, parentWindow);
                Set(key, "Use Context", Encoding.Unicode.GetBytes(Probe.Challenge + '\0'));
            }
            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(Probe.Challenge));
            // Fixed P-256 output buffer: exactly one SignHash call, no size-query signing call.
            uint status = Api.NCryptSignHash(key, 0, hash, hash.Length, signature,
                signature.Length, out int length, silent ? Silent : 0);
            bool verified = false;
            if (status == 0 && length == 64)
            {
                using ECDsa verifier = ECDsa.Create(new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP256,
                    Q = new ECPoint { X = publicBlob[8..40], Y = publicBlob[40..72] },
                });
                verified = verifier.VerifyHash(hash, signature,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }
            return new(Probe.StageName(stage), status, status == 0 ? length : 0, verified, matched, "sign");
        }
        catch (ProbeFailure failure)
        {
            return new(Probe.StageName(stage), failure.Status ?? 0x80004005, 0, false, matched, failure.Reason);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signature);
            if (key != 0) Api.NCryptFreeObject(key);
            if (provider != 0) Api.NCryptFreeObject(provider);
        }
    }

    private static byte[] ExportPublic(nint key)
    {
        byte[] value = new byte[72];
        Check(Api.NCryptExportKey(key, 0, "ECCPUBLICBLOB", 0, value, value.Length,
            out int size, Silent), "export_public");
        if (size != 72 || BinaryPrimitives.ReadUInt32LittleEndian(value) != 0x31534345 ||
            BinaryPrimitives.ReadUInt32LittleEndian(value.AsSpan(4)) != 32)
            throw new ProbeFailure("public_key_shape");
        return value;
    }

    private static uint ReadDword(nint handle, string property)
    {
        byte[] bytes = Get(handle, property);
        if (bytes.Length != 4) throw new ProbeFailure("property_shape",
            propertyFailure: new(property + ".ByteLength", 4, (uint)bytes.Length));
        return BinaryPrimitives.ReadUInt32LittleEndian(bytes);
    }
    private static byte[] Get(nint handle, string property)
    {
        byte[] value = new byte[2048];
        Check(Api.NCryptGetProperty(handle, property, value, value.Length, out int size, Silent),
            "property_read", new(property, null, null));
        if (size < 0 || size > value.Length) throw new ProbeFailure("property_size");
        return value[..size];
    }
    private static void Set(nint key, string property, byte[] value) =>
        Check(Api.NCryptSetProperty(key, property, value, value.Length, 0), "property_set");
    private static void SetWindow(nint key, nint window)
    {
        if (window == 0) throw new ProbeFailure("window_missing");
        Set(key, "HWND Handle", BitConverter.GetBytes(window.ToInt64()));
    }
    private static void Check(uint status, string reason, ProbePropertyFailure? propertyFailure = null)
    {
        if (status != 0) throw new ProbeFailure(reason, status, propertyFailure);
    }
    public void Dispose()
    {
        if (_key != 0) { Api.NCryptFreeObject(_key); _key = 0; }
        if (_provider != 0) { Api.NCryptFreeObject(_provider); _provider = 0; }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct UiPolicy
    {
        internal uint Version, Flags;
        [MarshalAs(UnmanagedType.LPWStr)] internal string CreationTitle;
        [MarshalAs(UnmanagedType.LPWStr)] internal string FriendlyName;
        [MarshalAs(UnmanagedType.LPWStr)] internal string Description;
    }

    private static class Api
    {
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        internal static extern uint NCryptOpenStorageProvider(out nint provider, string name, uint flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        internal static extern uint NCryptIsAlgSupported(nint provider, string algorithm, uint flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        internal static extern uint NCryptOpenKey(nint provider, out nint key, string name, uint legacy, uint flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        internal static extern uint NCryptCreatePersistedKey(nint provider, out nint key,
            string algorithm, string name, uint legacy, uint flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        internal static extern uint NCryptSetProperty(nint key, string property, byte[] value, int size, uint flags);
        [DllImport("ncrypt.dll", EntryPoint = "NCryptSetProperty", CharSet = CharSet.Unicode)]
        internal static extern uint NCryptSetUiPolicy(nint key, string property, nint value, int size, uint flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        internal static extern uint NCryptGetProperty(nint key, string property, byte[] value,
            int size, out int result, uint flags);
        [DllImport("ncrypt.dll")]
        internal static extern uint NCryptFinalizeKey(nint key, uint flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        internal static extern uint NCryptExportKey(nint key, nint export, string type, nint parameters,
            byte[] output, int size, out int result, uint flags);
        [DllImport("ncrypt.dll")]
        internal static extern uint NCryptSignHash(nint key, nint padding, byte[] hash, int hashSize,
            byte[] signature, int signatureSize, out int result, uint flags);
        [DllImport("ncrypt.dll")]
        internal static extern uint NCryptDeleteKey(nint key, uint flags);
        [DllImport("ncrypt.dll")]
        internal static extern uint NCryptFreeObject(nint handle);
    }
}
