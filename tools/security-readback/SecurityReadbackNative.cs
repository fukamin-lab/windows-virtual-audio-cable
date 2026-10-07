using System;
using System.Runtime.InteropServices;

namespace Wvac.SecurityReadback
{
    // Precompiled CLR4 helper for the fixed Windows PowerShell5 getter. Read operations only;
    // no privilege adjustment, firmware setter, BCD write or caller-selected variable/API.
    public static class NativeReads
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct CodeIntegrityInformation { public uint Length; public uint Options; }

        [DllImport("ntdll.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int NtQuerySystemInformation(int informationClass,
            ref CodeIntegrityInformation information, uint length, out uint returnLength);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint GetFirmwareEnvironmentVariableW(string name, string vendorGuid,
            [Out] byte[] buffer, uint length);

        public static uint? ReadCodeIntegrityOptions()
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT || IntPtr.Size != 8) return null;
            var information = new CodeIntegrityInformation { Length = 8 };
            uint returned;
            int status = NtQuerySystemInformation(103, ref information, 8, out returned);
            return status == 0 && returned == 8 && information.Length == 8 ? (uint?)information.Options : null;
        }
        public static bool? ReadSecureBoot()
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT || IntPtr.Size != 8) return null;
            byte[] value = new byte[1];
            try
            {
                uint length = GetFirmwareEnvironmentVariableW("SecureBoot",
                    "{8be4df61-93ca-11d2-aa0d-00e098032b8c}", value, 1);
                return length == 1 && value[0] <= 1 ? (bool?)(value[0] == 1) : null;
            }
            finally { Array.Clear(value, 0, value.Length); }
        }
    }
}
