using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace Wvac.FirstSoundGateS2;

internal static partial class CurrentUserDpapi
{
    private const uint CryptprotectUiForbidden = 0x1;
    private const int MaximumProtectedBytes = 256 * 1024;

    internal static byte[] Protect(ReadOnlySpan<byte> plaintext) => Transform(plaintext, true);

    internal static byte[] Unprotect(ReadOnlySpan<byte> ciphertext) => Transform(ciphertext, false);

    private static byte[] Transform(ReadOnlySpan<byte> input, bool protect)
    {
        if (!OperatingSystem.IsWindows() || input.IsEmpty || input.Length > MaximumProtectedBytes)
        {
            throw new GateS2Exception("dpapi_failure");
        }

        byte[] inputCopy = input.ToArray();
        IntPtr inputPointer = Marshal.AllocHGlobal(inputCopy.Length);
        try
        {
            Marshal.Copy(inputCopy, 0, inputPointer, inputCopy.Length);
            DataBlob inputBlob = new() { Size = inputCopy.Length, Data = inputPointer };
            bool succeeded = protect
                ? CryptProtectData(ref inputBlob, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                    CryptprotectUiForbidden, out DataBlob outputBlob)
                : CryptUnprotectData(ref inputBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                    IntPtr.Zero, CryptprotectUiForbidden, out outputBlob);
            if (!succeeded)
            {
                throw new GateS2Exception("dpapi_failure");
            }

            try
            {
                if (outputBlob.Size <= 0 || outputBlob.Size > MaximumProtectedBytes)
                {
                    throw new GateS2Exception("dpapi_failure");
                }
                byte[] output = new byte[outputBlob.Size];
                Marshal.Copy(outputBlob.Data, output, 0, output.Length);
                return output;
            }
            finally
            {
                if (outputBlob.Data != IntPtr.Zero)
                {
                    ZeroUnmanaged(outputBlob.Data, Math.Max(0, outputBlob.Size));
                    _ = LocalFree(outputBlob.Data);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(inputCopy);
            ZeroUnmanaged(inputPointer, inputCopy.Length);
            Marshal.FreeHGlobal(inputPointer);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        internal int Size;
        internal IntPtr Data;
    }

    [LibraryImport("crypt32.dll", EntryPoint = "CryptProtectData", SetLastError = true,
        StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptProtectData(ref DataBlob dataIn, string? description,
        IntPtr optionalEntropy, IntPtr reserved, IntPtr promptStruct, uint flags,
        out DataBlob dataOut);

    [LibraryImport("crypt32.dll", EntryPoint = "CryptUnprotectData", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptUnprotectData(ref DataBlob dataIn, IntPtr description,
        IntPtr optionalEntropy, IntPtr reserved, IntPtr promptStruct, uint flags,
        out DataBlob dataOut);

    [LibraryImport("kernel32.dll", EntryPoint = "LocalFree")]
    private static partial IntPtr LocalFree(IntPtr memory);

    private static unsafe void ZeroUnmanaged(IntPtr destination, int length)
    {
        if (destination != IntPtr.Zero && length > 0)
        {
            CryptographicOperations.ZeroMemory(new Span<byte>(destination.ToPointer(), length));
        }
    }
}

internal static partial class AtomicFile
{
    internal const uint MoveFileReplaceExisting = 0x1;
    internal const uint MoveFileWriteThrough = 0x8;

    internal static void MoveWriteThrough(string source, string destination, bool replace)
    {
        uint flags = MoveFileWriteThrough | (replace ? MoveFileReplaceExisting : 0);
        if (!MoveFileEx(source, destination, flags))
        {
            throw new GateS2Exception("storage_failure");
        }
    }

    [LibraryImport("kernel32.dll", EntryPoint = "MoveFileExW", SetLastError = true,
        StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool MoveFileEx(string existingFileName, string newFileName, uint flags);
}

internal static class ProtectedAcl
{
    private static readonly SecurityIdentifier SystemSid =
        new(WellKnownSidType.LocalSystemSid, null);

    private static SecurityIdentifier OwnerSid()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        return identity.User ?? throw new GateS2Exception("unsafe_storage");
    }

    internal static void ProtectDirectory(string path)
    {
        SecurityIdentifier owner = OwnerSid();
        DirectorySecurity security = new();
        security.SetOwner(owner);
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(owner, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).SetAccessControl(security);
        Verify(new DirectoryInfo(path).GetAccessControl(), true);
    }

    internal static void ProtectFile(string path)
    {
        SecurityIdentifier owner = OwnerSid();
        FileSecurity security = new();
        security.SetOwner(owner);
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(owner, FileSystemRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl,
            AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(security);
        Verify(new FileInfo(path).GetAccessControl(), false);
    }

    internal static void VerifyDirectory(string path) =>
        Verify(new DirectoryInfo(path).GetAccessControl(), true);

    internal static void VerifyFile(string path) =>
        Verify(new FileInfo(path).GetAccessControl(), false);

    private static void Verify(FileSystemSecurity security, bool directory)
    {
        SecurityIdentifier owner = OwnerSid();
        if (!security.AreAccessRulesProtected ||
            security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier actualOwner ||
            !actualOwner.Equals(owner))
        {
            throw new GateS2Exception("unsafe_storage");
        }

        AuthorizationRuleCollection rules = security.GetAccessRules(true, false,
            typeof(SecurityIdentifier));
        Dictionary<string, FileSystemAccessRule> observed = new(StringComparer.Ordinal);
        foreach (AuthorizationRule candidate in rules)
        {
            if (candidate is not FileSystemAccessRule rule || rule.IsInherited ||
                rule.AccessControlType != AccessControlType.Allow ||
                rule.IdentityReference is not SecurityIdentifier sid ||
                !observed.TryAdd(sid.Value, rule))
            {
                throw new GateS2Exception("unsafe_storage");
            }
        }
        if (observed.Count != 2 || !observed.TryGetValue(owner.Value, out var ownerRule) ||
            !observed.TryGetValue(SystemSid.Value, out var systemRule))
        {
            throw new GateS2Exception("unsafe_storage");
        }
        VerifyRule(ownerRule, directory);
        VerifyRule(systemRule, directory);
    }

    private static void VerifyRule(FileSystemAccessRule rule, bool directory)
    {
        InheritanceFlags expected = directory
            ? InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit
            : InheritanceFlags.None;
        if ((rule.FileSystemRights & FileSystemRights.FullControl) != FileSystemRights.FullControl ||
            rule.InheritanceFlags != expected || rule.PropagationFlags != PropagationFlags.None)
        {
            throw new GateS2Exception("unsafe_storage");
        }
    }
}

internal static class PathGuard
{
    internal static void RequireNoReparseComponents(string path)
    {
        string full = Path.GetFullPath(path);
        Stack<string> components = new();
        for (DirectoryInfo? cursor = new(full); cursor is not null; cursor = cursor.Parent)
        {
            components.Push(cursor.FullName);
        }
        while (components.Count > 0)
        {
            string component = components.Pop();
            if (!Directory.Exists(component) && !File.Exists(component)) continue;
            FileAttributes attributes;
            try
            {
                attributes = File.GetAttributes(component);
            }
            catch
            {
                throw new GateS2Exception("unsafe_storage");
            }
            if ((attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new GateS2Exception("unsafe_storage");
            }
        }
    }
}
