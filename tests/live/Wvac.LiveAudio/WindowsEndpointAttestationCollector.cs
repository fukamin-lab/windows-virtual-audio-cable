using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using NAudio.CoreAudioApi;
using NAudio.CoreAudioApi.Interfaces;

namespace Wvac.LiveAudio;

internal sealed record EndpointAttestationOutcome(
    EndpointAttestationEvaluation Evaluation,
    bool IdentityStable,
    AttestationFailureReason CurrentFailure,
    string EvidenceHmac)
{
    public bool Passed => Evaluation.Passed && IdentityStable &&
                          CurrentFailure == AttestationFailureReason.None;

    public object PublicDetails => EndpointAttestationEvidence.CreatePublicDetails(
        Evaluation, IdentityStable, CurrentFailure, EvidenceHmac);
}

internal sealed class AttestedEndpointLease : IDisposable
{
    private readonly EndpointAttestationSelector _selector;
    private readonly MMDeviceEnumerator _enumerator;
    private readonly EndpointNotificationEpoch _notifications;
    private readonly byte[] _key;
    private readonly RootAttestationSnapshot _initialRoot;
    private readonly Dictionary<EndpointRole, DataFlow> _flows;
    private readonly long _initialEpoch;
    private readonly string _initialIdentityHmac;
    private bool _disposed;

    internal AttestedEndpointLease(EndpointAttestationSelector selector,
        MMDeviceEnumerator enumerator, EndpointNotificationEpoch notifications,
        byte[] key, RootAttestationSnapshot initialRoot,
        EndpointAttestationEvaluation initialEvaluation, EndpointSet endpoints,
        Dictionary<EndpointRole, DataFlow> flows, long initialEpoch,
        string initialIdentityHmac, string initialEvidenceHmac)
    {
        _selector = selector;
        _enumerator = enumerator;
        _notifications = notifications;
        _key = key;
        _initialRoot = initialRoot;
        Endpoints = endpoints;
        _flows = flows;
        _initialEpoch = initialEpoch;
        _initialIdentityHmac = initialIdentityHmac;
        Outcome = new EndpointAttestationOutcome(initialEvaluation, true,
            AttestationFailureReason.None, initialEvidenceHmac);
    }

    public EndpointSet Endpoints { get; }
    public EndpointAttestationOutcome Outcome { get; private set; }

    public bool Revalidate()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_notifications.Epoch != _initialEpoch)
        {
            SetFailure(AttestationFailureReason.NotificationChurn, rootSnapshotsEqual: false);
            return false;
        }

        try
        {
            if (!WindowsEndpointAttestationCollector.TryReadRoot(_selector,
                    out var beforeRoot, out var rootFailure))
            {
                SetFailure(rootFailure, rootSnapshotsEqual: false);
                return false;
            }
            if (!WindowsEndpointAttestationCollector.RootSnapshotsEqual(
                    _initialRoot, beforeRoot))
            {
                var changed = EndpointAttestationEvaluation.Fail(
                    AttestationFailureReason.IdentityChanged);
                SetFailure(AttestationFailureReason.IdentityChanged,
                    EndpointAttestationEvidence.CreateHmac(_selector, beforeRoot,
                        changed, _key,
                        EndpointAttestationEvidenceStage.Revalidation, false,
                        AttestationFailureReason.IdentityChanged, false,
                        _notifications.Epoch == _initialEpoch), evaluation: changed);
                return false;
            }

            var snapshots = new List<EndpointAttestationSnapshot>(
                EndpointAttestationContract.Roles.Count);
            foreach (var role in EndpointAttestationContract.Roles)
            {
                snapshots.Add(WindowsEndpointAttestationCollector.CaptureTargetEndpoint(
                    Endpoints[role.Role], _flows[role.Role], _enumerator));
            }
            if (!WindowsEndpointAttestationCollector.TryReadRoot(_selector,
                    out var afterRoot, out rootFailure))
            {
                SetFailure(rootFailure, rootSnapshotsEqual: false);
                return false;
            }
            if (!WindowsEndpointAttestationCollector.RootSnapshotsEqual(beforeRoot, afterRoot) ||
                !WindowsEndpointAttestationCollector.RootSnapshotsEqual(_initialRoot, afterRoot))
            {
                var changed = EndpointAttestationEvaluation.Fail(
                    AttestationFailureReason.IdentityChanged);
                SetFailure(AttestationFailureReason.IdentityChanged,
                    EndpointAttestationEvidence.CreateHmac(_selector, afterRoot,
                        changed, _key,
                        EndpointAttestationEvidenceStage.Revalidation, false,
                        AttestationFailureReason.IdentityChanged, false,
                        _notifications.Epoch == _initialEpoch), evaluation: changed);
                return false;
            }

            var evaluation = EndpointAttestationValidator.Validate(_selector, afterRoot,
                snapshots);
            var currentIdentityHmac = EndpointAttestationEvidence.CreateIdentityHmac(
                _selector, afterRoot, evaluation, _key);
            var epochUnchanged = _notifications.Epoch == _initialEpoch;
            var identityEqual = evaluation.Passed && FixedTimeHexEquals(
                _initialIdentityHmac, currentIdentityHmac);
            var currentFailure = !epochUnchanged
                ? AttestationFailureReason.NotificationChurn
                : !evaluation.Passed
                    ? evaluation.FailureReason
                    : !identityEqual
                        ? AttestationFailureReason.IdentityChanged
                        : AttestationFailureReason.None;
            var currentHmac = EndpointAttestationEvidence.CreateHmac(_selector, afterRoot,
                evaluation, _key, EndpointAttestationEvidenceStage.Revalidation,
                currentFailure == AttestationFailureReason.None, currentFailure,
                true, epochUnchanged);
            if (!epochUnchanged)
            {
                SetFailure(AttestationFailureReason.NotificationChurn, currentHmac,
                    evaluation: evaluation);
                return false;
            }
            if (!evaluation.Passed || !identityEqual)
            {
                SetFailure(evaluation.Passed
                    ? AttestationFailureReason.IdentityChanged
                    : evaluation.FailureReason, currentHmac, evaluation: evaluation);
                return false;
            }

            Outcome = new EndpointAttestationOutcome(evaluation, true,
                AttestationFailureReason.None, currentHmac);
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            SetFailure(AttestationFailureReason.RuntimeQueryFailure, rootSnapshotsEqual: false);
            return false;
        }
    }

    private void SetFailure(AttestationFailureReason failure, string? hmac = null,
        bool rootSnapshotsEqual = true,
        EndpointAttestationEvaluation? evaluation = null)
    {
        var currentEvaluation = evaluation ?? EndpointAttestationEvaluation.Fail(failure);
        var evidence = hmac ?? EndpointAttestationEvidence.CreateHmac(_selector, _initialRoot,
            currentEvaluation, _key, EndpointAttestationEvidenceStage.Revalidation, false,
            failure, rootSnapshotsEqual, _notifications.Epoch == _initialEpoch);
        Outcome = new EndpointAttestationOutcome(currentEvaluation, false, failure, evidence);
    }

    private static bool FixedTimeHexEquals(string left, string right)
    {
        var leftBytes = Convert.FromHexString(left);
        var rightBytes = Convert.FromHexString(right);
        try
        {
            return CryptographicOperations.FixedTimeEquals(leftBytes, rightBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(leftBytes);
            CryptographicOperations.ZeroMemory(rightBytes);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            _enumerator.UnregisterEndpointNotificationCallback(_notifications);
        }
        finally
        {
            try
            {
                Endpoints.Dispose();
            }
            finally
            {
                try
                {
                    _enumerator.Dispose();
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(_key);
                }
            }
        }
    }
}

internal static class WindowsEndpointAttestationCollector
{
    private const uint CrSuccess = 0;
    private const uint CrNoSuchDeviceNode = 0x0000000d;
    private const uint CrBufferSmall = 0x0000001a;
    private const int MaximumPropertyBytes = 64 * 1024;
    private const uint DevPropTypeGuid = 0x0000000d;
    private const uint DevPropTypeString = 0x00000012;
    private const uint DevPropTypeStringList = 0x00002012;

    private static readonly DevPropKey DeviceHardwareIds =
        new(new Guid("A45C254E-DF1C-4EFD-8020-67D146A850E0"), 3);
    private static readonly DevPropKey DeviceService =
        new(new Guid("A45C254E-DF1C-4EFD-8020-67D146A850E0"), 6);
    private static readonly DevPropKey DeviceClass =
        new(new Guid("A45C254E-DF1C-4EFD-8020-67D146A850E0"), 9);
    private static readonly DevPropKey DeviceDriverInfPath =
        new(new Guid("A8B865DD-2E3D-4094-AD97-E593A70C75D6"), 5);
    private static readonly DevPropKey DeviceMatchingDeviceId =
        new(new Guid("A8B865DD-2E3D-4094-AD97-E593A70C75D6"), 8);
    private static readonly DevPropKey DeviceDriverProvider =
        new(new Guid("A8B865DD-2E3D-4094-AD97-E593A70C75D6"), 9);
    private static readonly DevPropKey DeviceContainerId =
        new(new Guid("8C7ED206-3F8A-4827-B3AB-AE9E1FAEFC6C"), 2);

    private static readonly PropertyKey MmDeviceContainerId =
        new(new Guid("8C7ED206-3F8A-4827-B3AB-AE9E1FAEFC6C"), 2);
    private static readonly PropertyKey DeviceInterfaceClassGuid =
        new(new Guid("026E516E-B814-414B-83CD-856D6FEF4822"), 4);
    private static readonly PropertyKey DeviceInterfaceReferenceString =
        new(new Guid("026E516E-B814-414B-83CD-856D6FEF4822"), 5);
    private static readonly PropertyKey DeviceInstanceId =
        new(new Guid("78C34FC8-104A-4ACA-9EA4-524D52996E57"), 256);
    private static readonly PropertyKey NeverSetAsDefaultEndpoint =
        new(new Guid("F3E80BEF-1723-4FF2-BCC4-7F83DC5E46D4"), 3);
    private static readonly PropertyKey SupportsEventDrivenMode =
        new(new Guid("1DA5D803-D492-4EDD-8C23-E0C0FFEE7F0E"), 7);

    public static bool TryOpen(EndpointAttestationSelector selector, ReadOnlySpan<byte> key,
        out AttestedEndpointLease lease, out EndpointAttestationOutcome failureOutcome)
    {
        lease = default!;
        var enumerator = new MMDeviceEnumerator();
        var notifications = new EndpointNotificationEpoch();
        var retainedDevices = new List<MMDevice>();
        var registered = false;
        var ownershipTransferred = false;
        try
        {
            var registerResult = enumerator.RegisterEndpointNotificationCallback(notifications);
            if (registerResult < 0)
            {
                failureOutcome = Failure(selector, AttestationFailureReason.RuntimeQueryFailure, key);
                return false;
            }
            registered = true;
            var startEpoch = notifications.Epoch;
            if (!TryReadRoot(selector, out var firstRoot, out var rootFailure))
            {
                failureOutcome = Failure(selector, rootFailure, key);
                return false;
            }

            var allSnapshots = new List<EndpointAttestationSnapshot>();
            var retained = new List<(EndpointAttestationSnapshot Snapshot, MMDevice Device)>();
            foreach (var flow in new[] { DataFlow.Render, DataFlow.Capture })
            {
                foreach (var device in enumerator.EnumerateAudioEndPoints(flow, DeviceState.All))
                {
                    var keep = false;
                    try
                    {
                        var container = ReadStrictProperty<Guid>(device, MmDeviceContainerId);
                        if (!container.Present || !container.TypeExact)
                        {
                            allSnapshots.Add(ShallowEndpoint(device, flow, container));
                            continue;
                        }
                        if (container.Value != firstRoot.ContainerId.Value)
                        {
                            allSnapshots.Add(ShallowEndpoint(device, flow, container));
                            continue;
                        }

                        var snapshot = CaptureTargetEndpoint(device, flow, enumerator);
                        allSnapshots.Add(snapshot);
                        retained.Add((snapshot, device));
                        retainedDevices.Add(device);
                        keep = true;
                    }
                    finally
                    {
                        if (!keep) device.Dispose();
                    }
                }
            }

            if (!TryReadRoot(selector, out var secondRoot, out rootFailure))
            {
                failureOutcome = Failure(selector, rootFailure, key);
                return false;
            }
            if (notifications.Epoch != startEpoch)
            {
                failureOutcome = Failure(selector, AttestationFailureReason.NotificationChurn, key);
                return false;
            }
            if (!RootSnapshotsEqual(firstRoot, secondRoot))
            {
                failureOutcome = Failure(selector, AttestationFailureReason.IdentityChanged, key,
                    secondRoot);
                return false;
            }

            var evaluation = EndpointAttestationValidator.Validate(selector, secondRoot,
                allSnapshots);
            var identityHmac = EndpointAttestationEvidence.CreateIdentityHmac(selector,
                secondRoot, evaluation, key);
            var evidenceHmac = EndpointAttestationEvidence.CreateHmac(selector, secondRoot,
                evaluation, key, EndpointAttestationEvidenceStage.InitialCapture,
                evaluation.Passed, evaluation.FailureReason, true, true);
            if (!evaluation.Passed)
            {
                failureOutcome = new EndpointAttestationOutcome(evaluation, false,
                    evaluation.FailureReason, evidenceHmac);
                return false;
            }

            var devices = new Dictionary<EndpointRole, MMDevice>();
            var flows = new Dictionary<EndpointRole, DataFlow>();
            foreach (var item in retained)
            {
                var contract = EndpointAttestationContract.Roles.Single(role =>
                    StringComparer.Ordinal.Equals(role.ReferenceString,
                        item.Snapshot.ReferenceString.Value));
                devices.Add(contract.Role, item.Device);
                flows.Add(contract.Role, item.Snapshot.Flow);
            }
            var endpointSet = EndpointSet.FromAttested(devices);
            retainedDevices.Clear();
            lease = new AttestedEndpointLease(selector, enumerator, notifications, key.ToArray(),
                secondRoot, evaluation, endpointSet, flows, startEpoch, identityHmac,
                evidenceHmac);
            failureOutcome = default!;
            ownershipTransferred = true;
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            failureOutcome = Failure(selector, AttestationFailureReason.RuntimeQueryFailure, key);
            return false;
        }
        finally
        {
            foreach (var device in retainedDevices)
            {
                try
                {
                    device.Dispose();
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    // Cleanup remains best-effort; no raw COM identity is surfaced.
                }
            }
            if (!ownershipTransferred)
            {
                try
                {
                    if (registered)
                    {
                        enumerator.UnregisterEndpointNotificationCallback(notifications);
                    }
                }
                finally
                {
                    enumerator.Dispose();
                }
            }
        }
    }

    internal static EndpointAttestationSnapshot CaptureTargetEndpoint(MMDevice endpoint,
        DataFlow observedFlow, MMDeviceEnumerator enumerator) =>
        CaptureEndpointIdentity(endpoint, observedFlow, enumerator) with
        { VolumeReady = EndpointSet.IsVolumeReady(endpoint) };

    // Ownership capture has no First Sound volume-readiness claim. Its caller reads
    // finite scalar/mute separately, including muted and zero-volume baselines.
    internal static EndpointAttestationSnapshot CaptureEndpointIdentity(MMDevice endpoint,
        DataFlow observedFlow, MMDeviceEnumerator enumerator)
    {
        var endpointContainer = ReadStrictProperty<Guid>(endpoint, MmDeviceContainerId);
        var endpointId = endpoint.ID;
        var state = endpoint.State;
        var friendlyName = endpoint.FriendlyName;
        var topology = endpoint.DeviceTopology;
        var connectorCount = topology.ConnectorCount;
        var connected = false;
        var subtype = Guid.Empty;
        var filterId = string.Empty;
        var filterInstance = StrictProperty<string>.Missing();
        var filterContainer = StrictProperty<Guid>.Missing();
        var interfaceClass = StrictProperty<Guid>.Missing();
        var referenceString = StrictProperty<string>.Missing();
        if (connectorCount == 1)
        {
            var endpointConnector = topology.GetConnector(0);
            connected = endpointConnector.IsConnected;
            if (connected)
            {
                var opaqueConnectedDeviceId = endpointConnector.ConnectedToDeviceId;
                using var filter = enumerator.GetDevice(opaqueConnectedDeviceId);
                filterId = filter.ID;
                filterInstance = ReadStrictProperty<string>(filter, DeviceInstanceId);
                filterContainer = ReadStrictProperty<Guid>(filter, MmDeviceContainerId);
                interfaceClass = ReadStrictProperty<Guid>(filter, DeviceInterfaceClassGuid);
                referenceString = ReadStrictProperty<string>(filter,
                    DeviceInterfaceReferenceString);
                var connectedConnector = endpointConnector.ConnectedTo;
                subtype = connectedConnector.Part.GetSubType;
            }
        }

        return new EndpointAttestationSnapshot(endpointId, filterId, endpointContainer,
            filterInstance, filterContainer, interfaceClass, referenceString, state, observedFlow,
            connectorCount, connected, subtype,
            ReadStrictProperty<string>(endpoint, PropertyKeys.PKEY_Device_DeviceDesc),
            ReadStrictProperty<string>(endpoint,
                PropertyKeys.PKEY_DeviceInterface_FriendlyName),
            friendlyName,
            ReadStrictProperty<uint>(endpoint, NeverSetAsDefaultEndpoint),
            ReadStrictProperty<uint>(endpoint, SupportsEventDrivenMode),
            EndpointSet.SupportsContractFormat(endpoint), false);
    }

    internal static StrictProperty<Guid> ReadEndpointContainer(MMDevice endpoint) =>
        ReadStrictProperty<Guid>(endpoint, MmDeviceContainerId);

    internal static EndpointAttestationSnapshot ShallowEndpoint(MMDevice endpoint,
        DataFlow observedFlow, StrictProperty<Guid> container) => new(
        endpoint.ID, string.Empty, container, StrictProperty<string>.Missing(),
        StrictProperty<Guid>.Missing(), StrictProperty<Guid>.Missing(),
        StrictProperty<string>.Missing(), endpoint.State, observedFlow, 0, false, Guid.Empty,
        StrictProperty<string>.Missing(), StrictProperty<string>.Missing(), string.Empty,
        StrictProperty<uint>.Missing(), StrictProperty<uint>.Missing(), false, false);

    internal static bool TryReadRoot(EndpointAttestationSelector selector,
        out RootAttestationSnapshot root, out AttestationFailureReason failure)
    {
        root = default!;
        var locateResult = CM_Locate_DevNodeW(out var devInst, selector.DeviceInstanceId, 0);
        failure = ClassifyLocateResult(locateResult);
        if (failure != AttestationFailureReason.None)
        {
            return false;
        }
        if (CM_Get_Device_ID_Size(out var idLength, devInst, 0) != CrSuccess ||
            idLength == 0 || idLength >= MaximumPropertyBytes / sizeof(char))
        {
            failure = AttestationFailureReason.RootQueryFailure;
            return false;
        }
        var instanceId = new StringBuilder(checked((int)idLength + 1));
        if (CM_Get_Device_IDW(devInst, instanceId, idLength + 1, 0) != CrSuccess)
        {
            failure = AttestationFailureReason.RootQueryFailure;
            return false;
        }
        if (CM_Get_DevNode_Status(out var status, out var problem, devInst, 0) != CrSuccess)
        {
            failure = AttestationFailureReason.RootQueryFailure;
            return false;
        }

        root = new RootAttestationSnapshot(instanceId.ToString(),
            ReadStringListProperty(devInst, DeviceHardwareIds),
            ReadStringProperty(devInst, DeviceMatchingDeviceId),
            ReadStringProperty(devInst, DeviceClass),
            ReadStringProperty(devInst, DeviceService),
            ReadStringProperty(devInst, DeviceDriverProvider),
            ReadStringProperty(devInst, DeviceDriverInfPath),
            ReadGuidProperty(devInst, DeviceContainerId), status, problem);
        failure = AttestationFailureReason.None;
        return true;
    }

    internal static AttestationFailureReason ClassifyLocateResult(uint configRet) =>
        configRet switch
        {
            CrSuccess => AttestationFailureReason.None,
            CrNoSuchDeviceNode => AttestationFailureReason.RootNotFound,
            _ => AttestationFailureReason.RootQueryFailure
        };

    internal static bool RootSnapshotsEqual(RootAttestationSnapshot left,
        RootAttestationSnapshot right) =>
        StringComparer.OrdinalIgnoreCase.Equals(left.DeviceInstanceId, right.DeviceInstanceId) &&
        PropertiesEqual(left.HardwareIds, right.HardwareIds,
            (a, b) => a.SequenceEqual(b, StringComparer.OrdinalIgnoreCase)) &&
        PropertiesEqual(left.MatchingDeviceId, right.MatchingDeviceId,
            StringComparer.OrdinalIgnoreCase.Equals) &&
        PropertiesEqual(left.ClassName, right.ClassName, StringComparer.OrdinalIgnoreCase.Equals) &&
        PropertiesEqual(left.ServiceName, right.ServiceName,
            StringComparer.OrdinalIgnoreCase.Equals) &&
        PropertiesEqual(left.ProviderName, right.ProviderName, StringComparer.Ordinal.Equals) &&
        PropertiesEqual(left.DriverInfPath, right.DriverInfPath,
            StringComparer.OrdinalIgnoreCase.Equals) &&
        PropertiesEqual(left.ContainerId, right.ContainerId, (a, b) => a == b) &&
        left.Status == right.Status && left.ProblemNumber == right.ProblemNumber;

    public static EndpointAttestationOutcome Failure(EndpointAttestationSelector selector,
        AttestationFailureReason failure, ReadOnlySpan<byte> key,
        RootAttestationSnapshot? root = null)
    {
        var evaluation = EndpointAttestationEvaluation.Fail(failure);
        var hmac = EndpointAttestationEvidence.CreateHmac(selector, root, evaluation, key,
            EndpointAttestationEvidenceStage.InitialCapture, false, failure,
            false, false);
        return new EndpointAttestationOutcome(evaluation, false, failure, hmac);
    }

    private static StrictProperty<T> ReadStrictProperty<T>(MMDevice device, PropertyKey key)
    {
        var properties = device.Properties;
        if (!properties.Contains(key)) return StrictProperty<T>.Missing();
        var value = properties[key].Value;
        return value is T exact ? StrictProperty<T>.Exact(exact) : StrictProperty<T>.WrongType();
    }

    private static StrictProperty<string> ReadStringProperty(uint devInst, DevPropKey key)
    {
        if (!TryReadDevNodeProperty(devInst, key, out var type, out var bytes, out var present))
        {
            return present ? StrictProperty<string>.WrongType() : StrictProperty<string>.Missing();
        }
        try
        {
            if (type != DevPropTypeString || bytes.Length < 2 || bytes.Length % 2 != 0)
            {
                return StrictProperty<string>.WrongType();
            }
            var value = Encoding.Unicode.GetString(bytes);
            if (!value.EndsWith('\0') || value[..^1].Contains('\0'))
            {
                return StrictProperty<string>.WrongType();
            }
            return StrictProperty<string>.Exact(value[..^1]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static StrictProperty<IReadOnlyList<string>> ReadStringListProperty(uint devInst,
        DevPropKey key)
    {
        if (!TryReadDevNodeProperty(devInst, key, out var type, out var bytes, out var present))
        {
            return present
                ? StrictProperty<IReadOnlyList<string>>.WrongType()
                : StrictProperty<IReadOnlyList<string>>.Missing();
        }
        try
        {
            if (type != DevPropTypeStringList || bytes.Length < 4 || bytes.Length % 2 != 0)
            {
                return StrictProperty<IReadOnlyList<string>>.WrongType();
            }
            var value = Encoding.Unicode.GetString(bytes);
            if (!value.EndsWith("\0\0", StringComparison.Ordinal))
            {
                return StrictProperty<IReadOnlyList<string>>.WrongType();
            }
            var items = value[..^2].Split('\0', StringSplitOptions.None);
            if (items.Length == 0 || items.Any(string.IsNullOrEmpty))
            {
                return StrictProperty<IReadOnlyList<string>>.WrongType();
            }
            return StrictProperty<IReadOnlyList<string>>.Exact(items);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static StrictProperty<Guid> ReadGuidProperty(uint devInst, DevPropKey key)
    {
        if (!TryReadDevNodeProperty(devInst, key, out var type, out var bytes, out var present))
        {
            return present ? StrictProperty<Guid>.WrongType() : StrictProperty<Guid>.Missing();
        }
        try
        {
            return type == DevPropTypeGuid && bytes.Length == 16
                ? StrictProperty<Guid>.Exact(new Guid(bytes))
                : StrictProperty<Guid>.WrongType();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static bool TryReadDevNodeProperty(uint devInst, DevPropKey key, out uint type,
        out byte[] bytes, out bool present)
    {
        type = 0;
        bytes = Array.Empty<byte>();
        var size = 0u;
        var mutableKey = key;
        var query = CM_Get_DevNode_PropertyW(devInst, ref mutableKey, out type, null,
            ref size, 0);
        if (query != CrBufferSmall || size == 0 || size > MaximumPropertyBytes)
        {
            present = query is CrSuccess or CrBufferSmall;
            return false;
        }
        bytes = new byte[size];
        var returnedSize = size;
        mutableKey = key;
        var fill = CM_Get_DevNode_PropertyW(devInst, ref mutableKey, out type, bytes,
            ref returnedSize, 0);
        if (fill != CrSuccess || returnedSize != size)
        {
            CryptographicOperations.ZeroMemory(bytes);
            bytes = Array.Empty<byte>();
            present = true;
            return false;
        }
        present = true;
        return true;
    }

    private static bool PropertiesEqual<T>(StrictProperty<T> left, StrictProperty<T> right,
        Func<T, T, bool> equals) => left.Present == right.Present &&
        left.TypeExact == right.TypeExact && (!left.TypeExact || equals(left.Value, right.Value));

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct DevPropKey(Guid formatId, uint propertyId)
    {
        public readonly Guid FormatId = formatId;
        public readonly uint PropertyId = propertyId;
    }

    [DllImport("CfgMgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CM_Locate_DevNodeW(out uint deviceInstance,
        string deviceId, uint flags);

    [DllImport("CfgMgr32.dll")]
    private static extern uint CM_Get_Device_ID_Size(out uint length, uint deviceInstance,
        uint flags);

    [DllImport("CfgMgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CM_Get_Device_IDW(uint deviceInstance, StringBuilder buffer,
        uint bufferLength, uint flags);

    [DllImport("CfgMgr32.dll")]
    private static extern uint CM_Get_DevNode_Status(out uint status, out uint problemNumber,
        uint deviceInstance, uint flags);

    [DllImport("CfgMgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CM_Get_DevNode_PropertyW(uint deviceInstance,
        ref DevPropKey propertyKey, out uint propertyType, [Out] byte[]? propertyBuffer,
        ref uint propertyBufferSize, uint flags);
}

[ComVisible(true)]
internal sealed class EndpointNotificationEpoch : IMMNotificationClient
{
    private long _epoch;
    public long Epoch => Interlocked.Read(ref _epoch);

    public void OnDeviceStateChanged(string deviceId, DeviceState newState) => Advance();
    public void OnDeviceAdded(string deviceId) => Advance();
    public void OnDeviceRemoved(string deviceId) => Advance();
    public void OnDefaultDeviceChanged(DataFlow flow, Role role, string defaultDeviceId) => Advance();
    public void OnPropertyValueChanged(string deviceId, PropertyKey key) => Advance();

    private void Advance() => Interlocked.Increment(ref _epoch);
}
