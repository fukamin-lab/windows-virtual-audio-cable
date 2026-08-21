using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace Wvac.ProtectedReceipts;

internal static partial class CurrentUserDpapi
{
    private const uint CryptprotectUiForbidden = 0x1;

    internal static byte[] Protect(byte[] plaintext)
    {
        return Transform(plaintext, protect: true);
    }

    internal static byte[] Unprotect(byte[] ciphertext)
    {
        return Transform(ciphertext, protect: false);
    }

    private static byte[] Transform(byte[] input, bool protect)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new ReceiptException(Reason.UnsupportedPlatform);
        }

        IntPtr inputPointer = Marshal.AllocHGlobal(input.Length);
        try
        {
            Marshal.Copy(input, 0, inputPointer, input.Length);
            DataBlob inputBlob = new() { Size = input.Length, Data = inputPointer };
            bool succeeded = protect
                ? CryptProtectData(
                    ref inputBlob,
                    null,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    CryptprotectUiForbidden,
                    out DataBlob outputBlob)
                : CryptUnprotectData(
                    ref inputBlob,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    CryptprotectUiForbidden,
                    out outputBlob);
            if (!succeeded)
            {
                throw new ReceiptException(Reason.DpapiFailure);
            }

            try
            {
                if (outputBlob.Size <= 0 || outputBlob.Size > 16 * 1024)
                {
                    throw new ReceiptException(Reason.DpapiFailure);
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
            ZeroUnmanaged(inputPointer, input.Length);
            Marshal.FreeHGlobal(inputPointer);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        internal int Size;
        internal IntPtr Data;
    }

    [LibraryImport("crypt32.dll", EntryPoint = "CryptProtectData", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptProtectData(
        ref DataBlob dataIn,
        string? description,
        IntPtr optionalEntropy,
        IntPtr reserved,
        IntPtr promptStruct,
        uint flags,
        out DataBlob dataOut);

    [LibraryImport("crypt32.dll", EntryPoint = "CryptUnprotectData", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptUnprotectData(
        ref DataBlob dataIn,
        IntPtr description,
        IntPtr optionalEntropy,
        IntPtr reserved,
        IntPtr promptStruct,
        uint flags,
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
    private const uint MovefileWriteThrough = 0x8;

    internal static void MoveNoReplaceWriteThrough(string source, string destination)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new ReceiptException(Reason.UnsupportedPlatform);
        }

        if (!MoveFileEx(source, destination, MovefileWriteThrough))
        {
            throw new ReceiptException(Reason.StorageFailure);
        }
    }

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "MoveFileExW",
        SetLastError = true,
        StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool MoveFileEx(string existingFileName, string newFileName, uint flags);
}

internal static class ProtectedAcl
{
    private static readonly SecurityIdentifier SystemSid =
        new(WellKnownSidType.LocalSystemSid, domainSid: null);

    internal static SecurityIdentifier CurrentOwnerSid()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        return identity.User ?? throw new ReceiptException(Reason.UnsafeStorage);
    }

    internal static string CurrentOwnerSidSha256()
    {
        byte[] sid = Encoding.UTF8.GetBytes(CurrentOwnerSid().Value);
        try
        {
            return StrictJson.Sha256Hex(sid);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sid);
        }
    }

    internal static void ProtectDirectory(string path)
    {
        SecurityIdentifier owner = CurrentOwnerSid();
        DirectorySecurity security = new();
        security.SetOwner(owner);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            owner,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            SystemSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        new DirectoryInfo(path).SetAccessControl(security);
        VerifyDirectory(path);
    }

    internal static void ProtectFile(string path)
    {
        SecurityIdentifier owner = CurrentOwnerSid();
        FileSecurity security = new();
        security.SetOwner(owner);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            owner,
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            SystemSid,
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(security);
        VerifyFile(path);
    }

    internal static void VerifyDirectory(string path)
    {
        VerifySecurity(new DirectoryInfo(path).GetAccessControl(), directory: true);
    }

    internal static void VerifyFile(string path)
    {
        VerifySecurity(new FileInfo(path).GetAccessControl(), directory: false);
    }

    private static void VerifySecurity(FileSystemSecurity security, bool directory)
    {
        SecurityIdentifier owner = CurrentOwnerSid();
        if (!security.AreAccessRulesProtected ||
            security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier actualOwner ||
            !actualOwner.Equals(owner))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        AuthorizationRuleCollection rules = security.GetAccessRules(
            includeExplicit: true,
            includeInherited: false,
            targetType: typeof(SecurityIdentifier));
        Dictionary<string, FileSystemAccessRule> explicitRules = new(StringComparer.Ordinal);
        foreach (AuthorizationRule authorizationRule in rules)
        {
            if (authorizationRule is not FileSystemAccessRule rule ||
                rule.IdentityReference is not SecurityIdentifier sid ||
                rule.AccessControlType != AccessControlType.Allow ||
                rule.IsInherited ||
                !explicitRules.TryAdd(sid.Value, rule))
            {
                throw new ReceiptException(Reason.UnsafeStorage);
            }
        }

        if (explicitRules.Count != 2 ||
            !explicitRules.TryGetValue(owner.Value, out FileSystemAccessRule? ownerRule) ||
            !explicitRules.TryGetValue(SystemSid.Value, out FileSystemAccessRule? systemRule))
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        VerifyRule(ownerRule, directory);
        VerifyRule(systemRule, directory);
    }

    private static void VerifyRule(FileSystemAccessRule rule, bool directory)
    {
        if ((rule.FileSystemRights & FileSystemRights.FullControl) != FileSystemRights.FullControl)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        InheritanceFlags expected = directory
            ? InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit
            : InheritanceFlags.None;
        if (rule.InheritanceFlags != expected || rule.PropagationFlags != PropagationFlags.None)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
    }
}

internal static class PathGuard
{
    internal static Func<string, FileAttributes> AttributeReader { get; set; } = File.GetAttributes;

    internal static void RequireNoReparse(string path)
    {
        FileAttributes attributes;
        try
        {
            attributes = AttributeReader(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or Win32Exception)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }

        if ((attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new ReceiptException(Reason.UnsafeStorage);
        }
    }

    internal static void RequireNoReparseComponents(string path)
    {
        string fullPath = Path.GetFullPath(path);
        Stack<string> components = new();
        DirectoryInfo? cursor = new(fullPath);
        while (cursor is not null)
        {
            components.Push(cursor.FullName);
            cursor = cursor.Parent;
        }

        while (components.Count > 0)
        {
            string component = components.Pop();
            if (Directory.Exists(component))
            {
                RequireNoReparse(component);
            }
        }
    }
}
