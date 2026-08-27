using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal sealed record RootDeviceNativeReadback(
    RootDeviceReadbackState State,
    int? Win32ErrorCode);

internal sealed record RootDeviceNativeRemoval(
    RootDeviceRollbackInvocation Invocation,
    int? Win32ErrorCode,
    bool RebootRequired);

internal interface IRootDeviceNativeApi
{
    RootDeviceNativeReadback ReadExact(
        string deviceInstanceId,
        string hardwareId);

    RootDeviceNativeRemoval RemoveExact(
        string deviceInstanceId,
        string hardwareId);
}

internal sealed class WindowsRootDeviceRollbackPort : IRootDeviceRollbackPort
{
    private const string ReadbackSchema = "WVAC_PRODUCTION_ROOT_DEVICE_ROLLBACK_READBACK_V1";
    private const string ForwardId = "create-root-device";
    private const string InverseId = "remove-root-device";
    private const string SelectorType = "root-device";
    private const string HardwareId = "Root\\FukaminVirtualAudioCable";
    private const string DeviceInstancePrefix = "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_";
    private const int ErrorNoSuchDevInst = 433;
    private const int ErrorNotFound = 1168;

    private readonly IRootDeviceNativeApi _nativeApi;

    internal WindowsRootDeviceRollbackPort()
        : this(new WindowsRootDeviceNativeApi())
    {
    }

    internal WindowsRootDeviceRollbackPort(IRootDeviceNativeApi nativeApi)
    {
        _nativeApi = nativeApi ?? throw new ArgumentNullException(nameof(nativeApi));
    }

    internal bool UsesExactWindowsNativeApi() =>
        _nativeApi.GetType() == typeof(WindowsRootDeviceNativeApi);

    public RootDeviceRollbackObservation RemoveOnceAndReadBack(
        ExactRollbackSelector selector)
    {
        ArgumentNullException.ThrowIfNull(selector);

        RootDeviceSelector parsed;
        try
        {
            parsed = ParseSelector(selector);
        }
        catch (OperatorException)
        {
            return Observation(
                RootDeviceRollbackInvocation.OutcomeUnknown,
                win32ErrorCode: null,
                rebootRequired: false,
                RootDeviceReadbackState.Unknown);
        }

        RootDeviceNativeReadback before = SafeRead(parsed);
        if (before.State != RootDeviceReadbackState.Exact)
        {
            bool knownAbsent = before.State == RootDeviceReadbackState.Absent &&
                before.Win32ErrorCode is null or ErrorNoSuchDevInst or ErrorNotFound;
            return Observation(
                knownAbsent
                    ? RootDeviceRollbackInvocation.NotNeeded
                    : RootDeviceRollbackInvocation.OutcomeUnknown,
                knownAbsent ? null : before.Win32ErrorCode,
                rebootRequired: false,
                before.State);
        }

        RootDeviceNativeRemoval removal = SafeRemove(parsed);
        RootDeviceNativeReadback after = SafeRead(parsed);
        return Observation(
            removal.Invocation,
            removal.Win32ErrorCode,
            removal.RebootRequired,
            after.State);
    }

    private RootDeviceNativeReadback SafeRead(RootDeviceSelector selector)
    {
        try
        {
            return _nativeApi.ReadExact(
                selector.DeviceInstanceId,
                selector.HardwareId);
        }
        catch (Exception exception) when (IsNativeBoundaryException(exception))
        {
            return new RootDeviceNativeReadback(
                RootDeviceReadbackState.Unknown,
                Win32ErrorCode: null);
        }
    }

    private RootDeviceNativeRemoval SafeRemove(RootDeviceSelector selector)
    {
        try
        {
            return _nativeApi.RemoveExact(
                selector.DeviceInstanceId,
                selector.HardwareId);
        }
        catch (Exception exception) when (IsNativeBoundaryException(exception))
        {
            return new RootDeviceNativeRemoval(
                RootDeviceRollbackInvocation.OutcomeUnknown,
                Win32ErrorCode: null,
                RebootRequired: false);
        }
    }

    private static bool IsNativeBoundaryException(Exception exception) => exception is
        DllNotFoundException or
        EntryPointNotFoundException or
        BadImageFormatException or
        MarshalDirectiveException or
        SEHException or
        OverflowException;

    private static RootDeviceSelector ParseSelector(ExactRollbackSelector owner)
    {
        JsonElement selector = owner.CloneJsonElement();
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            selector,
            "schema",
            "runId",
            "manifestSha256",
            "forwardId",
            "inverseId",
            "targetScopeSha256",
            "sourceAndPackageBindingSha256",
            "selectorType",
            "selectorData");
        _ = StrictJson.RequireLiteral(value["schema"], ContractConstants.RollbackSelectorSchema);
        string runId = StrictJson.RequireRunId(value["runId"]);
        _ = StrictJson.RequireSha256(value["manifestSha256"]);
        _ = StrictJson.RequireLiteral(value["forwardId"], ForwardId);
        _ = StrictJson.RequireLiteral(value["inverseId"], InverseId);
        _ = StrictJson.RequireSha256(value["targetScopeSha256"]);
        _ = StrictJson.RequireSha256(value["sourceAndPackageBindingSha256"]);
        _ = StrictJson.RequireLiteral(value["selectorType"], SelectorType);

        Dictionary<string, JsonElement> data = StrictJson.RequireObject(
            value["selectorData"],
            "deviceInstanceId",
            "hardwareId");
        string deviceInstanceId = StrictJson.RequireString(
            data["deviceInstanceId"],
            maximumLength: 256);
        string hardwareId = StrictJson.RequireString(
            data["hardwareId"],
            maximumLength: 64);
        if (!Guid.TryParseExact(runId, "D", out Guid parsedRunId) ||
            !string.Equals(
                deviceInstanceId,
                DeviceInstancePrefix + parsedRunId.ToString("N").ToUpperInvariant(),
                StringComparison.Ordinal) ||
            !string.Equals(hardwareId, HardwareId, StringComparison.Ordinal))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        return new RootDeviceSelector(deviceInstanceId, hardwareId);
    }

    private static RootDeviceRollbackObservation Observation(
        RootDeviceRollbackInvocation invocation,
        int? win32ErrorCode,
        bool rebootRequired,
        RootDeviceReadbackState readbackState)
    {
        int? normalizedError = win32ErrorCode is >= 0 and <= 65_535
            ? win32ErrorCode
            : null;
        JsonElement privacySafe = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ReadbackSchema,
            ["invocation"] = invocation.ToString(),
            ["win32ErrorCode"] = normalizedError,
            ["rebootRequired"] = rebootRequired,
            ["readbackState"] = readbackState.ToString(),
        });
        byte[] canonical = StrictJson.Canonicalize(privacySafe);
        try
        {
            return new RootDeviceRollbackObservation(
                invocation,
                normalizedError,
                rebootRequired,
                readbackState,
                StrictJson.Sha256Hex(canonical));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private sealed record RootDeviceSelector(
        string DeviceInstanceId,
        string HardwareId)
    {
        public override string ToString() => nameof(RootDeviceSelector);
    }
}

internal sealed class WindowsRootDeviceNativeApi : IRootDeviceNativeApi
{
    private const int ErrorInsufficientBuffer = 122;
    private const int ErrorNoSuchDevInst = 433;
    private const int ErrorNotFound = 1168;
    private const uint SpdrpHardwareId = 0x00000001;
    private const uint RegMultiSz = 7;
    private const int MaximumHardwareIdBytes = 64 * 1024;

    public RootDeviceNativeReadback ReadExact(
        string deviceInstanceId,
        string hardwareId) => WithExactDevice(
            deviceInstanceId,
            hardwareId,
            static (_, _) => new RootDeviceNativeReadback(
                RootDeviceReadbackState.Exact,
                Win32ErrorCode: null),
            static (state, error) => new RootDeviceNativeReadback(state, error));

    public RootDeviceNativeRemoval RemoveExact(
        string deviceInstanceId,
        string hardwareId) => WithExactDevice(
            deviceInstanceId,
            hardwareId,
            static (deviceInfoSet, data) =>
            {
                SpDevInfoData mutableData = data;
                bool succeeded = DiUninstallDevice(
                    IntPtr.Zero,
                    deviceInfoSet,
                    ref mutableData,
                    flags: 0,
                    out bool rebootRequired);
                if (succeeded)
                {
                    return new RootDeviceNativeRemoval(
                        RootDeviceRollbackInvocation.Succeeded,
                        Win32ErrorCode: 0,
                        rebootRequired);
                }

                int error = Marshal.GetLastWin32Error();
                return new RootDeviceNativeRemoval(
                    error == 0
                        ? RootDeviceRollbackInvocation.OutcomeUnknown
                        : RootDeviceRollbackInvocation.Failed,
                    NormalizeError(error),
                    RebootRequired: false);
            },
            static (state, error) => new RootDeviceNativeRemoval(
                state == RootDeviceReadbackState.Absent
                    ? RootDeviceRollbackInvocation.NotNeeded
                    : RootDeviceRollbackInvocation.OutcomeUnknown,
                error,
                RebootRequired: false));

    private static TResult WithExactDevice<TResult>(
        string deviceInstanceId,
        string hardwareId,
        Func<SafeDeviceInfoSetHandle, SpDevInfoData, TResult> exact,
        Func<RootDeviceReadbackState, int?, TResult> unavailable)
    {
        ArgumentException.ThrowIfNullOrEmpty(deviceInstanceId);
        ArgumentException.ThrowIfNullOrEmpty(hardwareId);
        using SafeDeviceInfoSetHandle deviceInfoSet = SetupDiCreateDeviceInfoList(
            IntPtr.Zero,
            IntPtr.Zero);
        if (deviceInfoSet.IsInvalid)
        {
            return unavailable(
                RootDeviceReadbackState.Unknown,
                NormalizeError(Marshal.GetLastWin32Error()));
        }

        SpDevInfoData data = SpDevInfoData.Create();
        if (!SetupDiOpenDeviceInfoW(
                deviceInfoSet,
                deviceInstanceId,
                IntPtr.Zero,
                openFlags: 0,
                ref data))
        {
            int error = Marshal.GetLastWin32Error();
            return unavailable(
                error is ErrorNoSuchDevInst or ErrorNotFound
                    ? RootDeviceReadbackState.Absent
                    : RootDeviceReadbackState.Unknown,
                NormalizeError(error));
        }

        if (!TryReadHardwareIds(deviceInfoSet, ref data, out string[] hardwareIds))
        {
            return unavailable(RootDeviceReadbackState.Unknown, null);
        }

        bool matched = hardwareIds.Contains(hardwareId, StringComparer.OrdinalIgnoreCase);
        return matched
            ? exact(deviceInfoSet, data)
            : unavailable(RootDeviceReadbackState.SelectorMismatch, null);
    }

    private static bool TryReadHardwareIds(
        SafeDeviceInfoSetHandle deviceInfoSet,
        ref SpDevInfoData data,
        out string[] hardwareIds)
    {
        hardwareIds = [];
        _ = SetupDiGetDeviceRegistryPropertyW(
            deviceInfoSet,
            ref data,
            SpdrpHardwareId,
            out uint propertyType,
            propertyBuffer: null,
            propertyBufferSize: 0,
            out uint requiredSize);
        if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer ||
            propertyType != RegMultiSz ||
            requiredSize < 4 ||
            requiredSize > MaximumHardwareIdBytes ||
            requiredSize % sizeof(char) != 0)
        {
            return false;
        }

        byte[] buffer = new byte[checked((int)requiredSize)];
        try
        {
            if (!SetupDiGetDeviceRegistryPropertyW(
                    deviceInfoSet,
                    ref data,
                    SpdrpHardwareId,
                    out propertyType,
                    buffer,
                    requiredSize,
                    out uint returnedSize) ||
                propertyType != RegMultiSz ||
                returnedSize != requiredSize ||
                buffer[^1] != 0 ||
                buffer[^2] != 0 ||
                buffer[^3] != 0 ||
                buffer[^4] != 0)
            {
                return false;
            }

            string multiString = Encoding.Unicode.GetString(buffer);
            if (!multiString.EndsWith("\0\0", StringComparison.Ordinal))
            {
                return false;
            }

            string body = multiString[..^2];
            if (body.Length == 0 || body.Contains("\0\0", StringComparison.Ordinal))
            {
                return false;
            }

            hardwareIds = body.Split('\0', StringSplitOptions.None);
            return hardwareIds.Length != 0 && hardwareIds.All(static value =>
                value.Length is > 0 and <= 256 &&
                value.IndexOf('\0') < 0 &&
                string.Equals(value, value.Trim(), StringComparison.Ordinal));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static int? NormalizeError(int error) => error is >= 0 and <= 65_535
        ? error
        : null;

    [StructLayout(LayoutKind.Sequential)]
    private struct SpDevInfoData
    {
        internal uint Size;
        internal Guid ClassGuid;
        internal uint DeviceInstance;
        internal IntPtr Reserved;

        internal static SpDevInfoData Create() => new()
        {
            Size = checked((uint)Marshal.SizeOf<SpDevInfoData>()),
        };
    }

    private sealed class SafeDeviceInfoSetHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeDeviceInfoSetHandle()
            : base(ownsHandle: true)
        {
        }

        protected override bool ReleaseHandle() => SetupDiDestroyDeviceInfoList(handle);
    }

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern SafeDeviceInfoSetHandle SetupDiCreateDeviceInfoList(
        IntPtr classGuid,
        IntPtr parentWindow);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiOpenDeviceInfoW(
        SafeDeviceInfoSetHandle deviceInfoSet,
        string deviceInstanceId,
        IntPtr parentWindow,
        uint openFlags,
        ref SpDevInfoData deviceInfoData);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiGetDeviceRegistryPropertyW(
        SafeDeviceInfoSetHandle deviceInfoSet,
        ref SpDevInfoData deviceInfoData,
        uint property,
        out uint propertyRegistryDataType,
        [Out] byte[]? propertyBuffer,
        uint propertyBufferSize,
        out uint requiredSize);

    [DllImport("setupapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr deviceInfoSet);

    [DllImport("newdev.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DiUninstallDevice(
        IntPtr parentWindow,
        SafeDeviceInfoSetHandle deviceInfoSet,
        ref SpDevInfoData deviceInfoData,
        uint flags,
        [MarshalAs(UnmanagedType.Bool)] out bool needReboot);
}
