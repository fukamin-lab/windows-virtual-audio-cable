using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using NAudio.CoreAudioApi;
using NAudio.Wave;

namespace Wvac.LiveAudio;

internal enum EndpointRole
{
    CableAPlayback,
    CableARecording,
    CableBPlayback,
    CableBRecording
}

internal sealed record EndpointRoleMatch(
    EndpointRole Role,
    bool DeviceDescriptionExact,
    bool InterfaceFriendlyNameExact,
    bool FriendlyNameExact,
    bool FriendlyNameComposite);

internal sealed class EndpointFlowVisibility
{
    public int TotalCount { get; private set; }
    public int ActiveCount { get; private set; }
    public int DisabledCount { get; private set; }
    public int NotPresentCount { get; private set; }
    public int UnpluggedCount { get; private set; }

    public object PublicDetails => new
    {
        total_count = TotalCount,
        active_count = ActiveCount,
        disabled_count = DisabledCount,
        not_present_count = NotPresentCount,
        unplugged_count = UnpluggedCount
    };

    public void Observe(DeviceState state)
    {
        TotalCount++;
        switch (state)
        {
            case DeviceState.Active:
                ActiveCount++;
                break;
            case DeviceState.Disabled:
                DisabledCount++;
                break;
            case DeviceState.NotPresent:
                NotPresentCount++;
                break;
            case DeviceState.Unplugged:
                UnpluggedCount++;
                break;
        }
    }
}

internal sealed class EndpointRoleVisibility
{
    public int CandidateCount { get; private set; }
    public int ExactIdentityCount { get; private set; }
    public int ExactFriendlyNameOnlyCount { get; private set; }
    public int CompositeFriendlyNameOnlyCount { get; private set; }
    public int ActiveCount { get; private set; }
    public int DisabledCount { get; private set; }
    public int NotPresentCount { get; private set; }
    public int UnpluggedCount { get; private set; }
    public int FlowMatchCount { get; private set; }

    public object PublicDetails => new
    {
        candidate_count = CandidateCount,
        classification = Classify(),
        exact_identity_count = ExactIdentityCount,
        exact_friendly_name_only_count = ExactFriendlyNameOnlyCount,
        composite_friendly_name_only_count = CompositeFriendlyNameOnlyCount,
        active_count = ActiveCount,
        disabled_count = DisabledCount,
        not_present_count = NotPresentCount,
        unplugged_count = UnpluggedCount,
        flow_match_count = FlowMatchCount
    };

    public void Observe(DeviceState state, bool flowMatches, EndpointRoleMatch match)
    {
        CandidateCount++;
        if (match.DeviceDescriptionExact || match.InterfaceFriendlyNameExact)
        {
            ExactIdentityCount++;
        }
        else if (match.FriendlyNameExact)
        {
            ExactFriendlyNameOnlyCount++;
        }
        else
        {
            CompositeFriendlyNameOnlyCount++;
        }
        if (flowMatches)
        {
            FlowMatchCount++;
        }

        switch (state)
        {
            case DeviceState.Active:
                ActiveCount++;
                break;
            case DeviceState.Disabled:
                DisabledCount++;
                break;
            case DeviceState.NotPresent:
                NotPresentCount++;
                break;
            case DeviceState.Unplugged:
                UnpluggedCount++;
                break;
        }
    }

    private string Classify()
    {
        var kinds = (ExactIdentityCount > 0 ? 1 : 0)
            + (ExactFriendlyNameOnlyCount > 0 ? 1 : 0)
            + (CompositeFriendlyNameOnlyCount > 0 ? 1 : 0);
        if (kinds == 0)
        {
            return "none";
        }
        if (kinds > 1)
        {
            return "mixed";
        }
        if (ExactIdentityCount > 0)
        {
            return "exact_identity";
        }
        return ExactFriendlyNameOnlyCount > 0
            ? "exact_friendly_name"
            : "composite_friendly_name";
    }
}

internal sealed record EndpointVisibilitySummary(
    int CandidateCount,
    int ActiveCount,
    int DisabledCount,
    int NotPresentCount,
    int UnpluggedCount,
    int ExactDeviceDescriptionCount,
    int ExactInterfaceFriendlyNameCount,
    int ExactFriendlyNameCount,
    int CompositeFriendlyNameCount,
    int FlowMatchCount,
    IReadOnlyDictionary<DataFlow, EndpointFlowVisibility> EnumeratedFlows,
    IReadOnlyDictionary<EndpointRole, EndpointRoleVisibility> Roles)
{
    public object PublicDetails => new
    {
        candidate_count = CandidateCount,
        active_count = ActiveCount,
        disabled_count = DisabledCount,
        not_present_count = NotPresentCount,
        unplugged_count = UnpluggedCount,
        exact_device_description_count = ExactDeviceDescriptionCount,
        exact_interface_friendly_name_count = ExactInterfaceFriendlyNameCount,
        exact_friendly_name_count = ExactFriendlyNameCount,
        composite_friendly_name_count = CompositeFriendlyNameCount,
        flow_match_count = FlowMatchCount,
        enumerated_endpoints = new
        {
            render = EnumeratedFlows[DataFlow.Render].PublicDetails,
            capture = EnumeratedFlows[DataFlow.Capture].PublicDetails
        },
        roles = new
        {
            cable_a_playback = Roles[EndpointRole.CableAPlayback].PublicDetails,
            cable_a_recording = Roles[EndpointRole.CableARecording].PublicDetails,
            cable_b_playback = Roles[EndpointRole.CableBPlayback].PublicDetails,
            cable_b_recording = Roles[EndpointRole.CableBRecording].PublicDetails
        }
    };
}

internal sealed class EndpointSet : IDisposable
{
    public const int SampleRate = 48_000;
    public const int Channels = 2;
    public const int BitsPerSample = 16;
    public const int BytesPerFrame = 4;
    public const int BytesPerSecond = SampleRate * BytesPerFrame;
    public static WaveFormat CanonicalFormat => new WaveFormatExtensible(SampleRate, BitsPerSample, Channels);

    private static readonly IReadOnlyDictionary<EndpointRole, (string Name, DataFlow Flow)> Contract =
        new Dictionary<EndpointRole, (string, DataFlow)>
        {
            [EndpointRole.CableAPlayback] = ("Virtual Cable A Playback", DataFlow.Render),
            [EndpointRole.CableARecording] = ("Virtual Cable A Recording", DataFlow.Capture),
            [EndpointRole.CableBPlayback] = ("Virtual Cable B Playback", DataFlow.Render),
            [EndpointRole.CableBRecording] = ("Virtual Cable B Recording", DataFlow.Capture)
        };

    private static readonly IReadOnlyDictionary<EndpointRole, string> InterfaceFriendlyNames =
        new Dictionary<EndpointRole, string>
        {
            [EndpointRole.CableAPlayback] = "WVAC Topology Cable A Playback",
            [EndpointRole.CableARecording] = "WVAC Topology Cable A Recording",
            [EndpointRole.CableBPlayback] = "WVAC Topology Cable B Playback",
            [EndpointRole.CableBRecording] = "WVAC Topology Cable B Recording"
        };

    internal static string DeviceDescriptionFor(EndpointRole role) => Contract[role].Name;
    internal static string InterfaceFriendlyNameFor(EndpointRole role) =>
        InterfaceFriendlyNames[role];

    private readonly Dictionary<EndpointRole, MMDevice> _devices;

    private EndpointSet(Dictionary<EndpointRole, MMDevice> devices, bool exactNames, bool exactFlows,
        bool formatSupported, bool volumeReady, bool duplicateFree)
    {
        _devices = devices;
        ExactNames = exactNames;
        ExactFlows = exactFlows;
        FormatSupported = formatSupported;
        VolumeReady = volumeReady;
        DuplicateFree = duplicateFree;
    }

    public bool ExactNames { get; }
    public bool ExactFlows { get; }
    public bool FormatSupported { get; }
    public bool VolumeReady { get; }
    public bool DuplicateFree { get; }
    public bool IsComplete => _devices.Count == Contract.Count && ExactNames && ExactFlows &&
                              FormatSupported && VolumeReady && DuplicateFree;

    public MMDevice this[EndpointRole role] => _devices[role];

    internal bool MatchesResolvedIdentities(
        IReadOnlyDictionary<EndpointRole, string> identities) =>
        identities.Count == Contract.Count && Contract.Keys.All(role =>
            identities.TryGetValue(role, out var identity) &&
            _devices.TryGetValue(role, out var device) &&
            StringComparer.OrdinalIgnoreCase.Equals(identity, device.ID));

    internal static EndpointSet FromAttested(Dictionary<EndpointRole, MMDevice> devices)
    {
        if (devices.Count != Contract.Count || Contract.Keys.Any(role => !devices.ContainsKey(role)))
        {
            throw new ArgumentException("The attested endpoint set must contain every fixed role.",
                nameof(devices));
        }

        return new EndpointSet(devices, true, true, true, true, true);
    }

    public static EndpointSet FindAndValidate()
    {
        using var enumerator = new MMDeviceEnumerator();
        var matches = new Dictionary<EndpointRole, List<(MMDevice Device, DataFlow Flow)>>();
        foreach (var role in Contract.Keys)
        {
            matches[role] = new List<(MMDevice, DataFlow)>();
        }

        foreach (var flow in new[] { DataFlow.Render, DataFlow.Capture })
        {
            foreach (var device in enumerator.EnumerateAudioEndPoints(flow, DeviceState.Active))
            {
                EndpointRole? matchedRole = null;
                foreach (var pair in Contract)
                {
                    if (StringComparer.Ordinal.Equals(pair.Value.Name, device.FriendlyName))
                    {
                        matchedRole = pair.Key;
                        break;
                    }
                }
                if (matchedRole is { } role)
                {
                    matches[role].Add((device, flow));
                }
                else
                {
                    device.Dispose();
                }
            }
        }

        var duplicateFree = matches.Values.All(list => list.Count <= 1);
        var exactNames = matches.Values.All(list => list.Count == 1);
        var exactFlows = exactNames && matches.All(pair => pair.Value[0].Flow == Contract[pair.Key].Flow);
        var selected = new Dictionary<EndpointRole, MMDevice>();
        foreach (var pair in matches)
        {
            if (pair.Value.Count == 1 && pair.Value[0].Flow == Contract[pair.Key].Flow)
            {
                selected[pair.Key] = pair.Value[0].Device;
            }
            else
            {
                foreach (var match in pair.Value)
                {
                    match.Device.Dispose();
                }
            }
        }

        var formatSupported = selected.Count == Contract.Count && selected.Values.All(SupportsContractFormat);
        var volumeReady = selected.Count == Contract.Count && selected.Values.All(IsVolumeReady);
        return new EndpointSet(selected, exactNames, exactFlows, formatSupported, volumeReady, duplicateFree);
    }

    public static EndpointVisibilitySummary InspectVisibility()
    {
        using var enumerator = new MMDeviceEnumerator();
        var roleVisibility = Contract.Keys.ToDictionary(
            role => role,
            _ => new EndpointRoleVisibility());
        var flowVisibility = new Dictionary<DataFlow, EndpointFlowVisibility>
        {
            [DataFlow.Render] = new EndpointFlowVisibility(),
            [DataFlow.Capture] = new EndpointFlowVisibility()
        };
        var candidateCount = 0;
        var activeCount = 0;
        var disabledCount = 0;
        var notPresentCount = 0;
        var unpluggedCount = 0;
        var exactDeviceDescriptionCount = 0;
        var exactInterfaceFriendlyNameCount = 0;
        var exactFriendlyNameCount = 0;
        var compositeFriendlyNameCount = 0;
        var flowMatchCount = 0;

        foreach (var flow in new[] { DataFlow.Render, DataFlow.Capture })
        {
            foreach (var device in enumerator.EnumerateAudioEndPoints(flow, DeviceState.All))
            {
                try
                {
                    var state = device.State;
                    flowVisibility[flow].Observe(state);
                    var friendlyName = TryRead(() => device.FriendlyName);
                    var interfaceFriendlyName = TryRead(() => device.DeviceFriendlyName);
                    var deviceDescription = TryReadDeviceDescription(device);
                    var match = MatchRole(friendlyName, interfaceFriendlyName, deviceDescription);
                    if (match is not { } matched)
                    {
                        continue;
                    }

                    candidateCount++;
                    var matchedRole = matched.Role;
                    var expected = Contract[matchedRole];
                    var flowMatches = flow == expected.Flow;
                    if (flowMatches)
                    {
                        flowMatchCount++;
                    }
                    if (matched.DeviceDescriptionExact)
                    {
                        exactDeviceDescriptionCount++;
                    }
                    if (matched.InterfaceFriendlyNameExact)
                    {
                        exactInterfaceFriendlyNameCount++;
                    }
                    if (matched.FriendlyNameExact)
                    {
                        exactFriendlyNameCount++;
                    }
                    if (matched.FriendlyNameComposite)
                    {
                        compositeFriendlyNameCount++;
                    }
                    roleVisibility[matchedRole].Observe(
                        state,
                        flowMatches,
                        matched);
                    activeCount += state == DeviceState.Active ? 1 : 0;
                    disabledCount += state == DeviceState.Disabled ? 1 : 0;
                    notPresentCount += state == DeviceState.NotPresent ? 1 : 0;
                    unpluggedCount += state == DeviceState.Unplugged ? 1 : 0;
                }
                finally
                {
                    device.Dispose();
                }
            }
        }

        return new EndpointVisibilitySummary(
            candidateCount,
            activeCount,
            disabledCount,
            notPresentCount,
            unpluggedCount,
            exactDeviceDescriptionCount,
            exactInterfaceFriendlyNameCount,
            exactFriendlyNameCount,
            compositeFriendlyNameCount,
            flowMatchCount,
            flowVisibility,
            roleVisibility);
    }

    private static EndpointRoleMatch? MatchRole(
        string? friendlyName,
        string? interfaceFriendlyName,
        string? deviceDescription)
    {
        foreach (var pair in Contract)
        {
            var deviceDescriptionExact = StringComparer.Ordinal.Equals(
                deviceDescription,
                pair.Value.Name);
            var interfaceFriendlyNameExact = StringComparer.Ordinal.Equals(
                interfaceFriendlyName,
                InterfaceFriendlyNames[pair.Key]);
            var friendlyNameExact = StringComparer.Ordinal.Equals(
                friendlyName,
                pair.Value.Name);
            var friendlyNameComposite = !friendlyNameExact && friendlyName?.Contains(
                pair.Value.Name,
                StringComparison.Ordinal) == true;
            if (deviceDescriptionExact || interfaceFriendlyNameExact || friendlyNameExact || friendlyNameComposite)
            {
                return new EndpointRoleMatch(
                    pair.Key,
                    deviceDescriptionExact,
                    interfaceFriendlyNameExact,
                    friendlyNameExact,
                    friendlyNameComposite);
            }
        }
        return null;
    }

    private static string? TryRead(Func<string> operation)
    {
        try
        {
            return operation();
        }
        catch (COMException)
        {
            return null;
        }
    }

    private static string? TryReadDeviceDescription(MMDevice device)
    {
        try
        {
            return device.Properties.TryGetValue<string>(
                PropertyKeys.PKEY_Device_DeviceDesc,
                out var value)
                ? value
                : null;
        }
        catch (COMException)
        {
            return null;
        }
    }

    internal static bool SupportsContractFormat(MMDevice device)
    {
        try
        {
            using var client = device.AudioClient;
            var format = CanonicalFormat;
            return client.IsFormatSupported(AudioClientShareMode.Shared, format) &&
                   client.IsFormatSupported(AudioClientShareMode.Exclusive, format);
        }
        catch (COMException)
        {
            return false;
        }
    }

    internal static bool IsVolumeReady(MMDevice device)
    {
        try
        {
            var volume = device.AudioEndpointVolume;
            return !volume.Mute && volume.MasterVolumeLevelScalar >= 0.99f;
        }
        catch (COMException)
        {
            return false;
        }
    }

    public void Dispose()
    {
        foreach (var device in _devices.Values)
        {
            device.Dispose();
        }
        _devices.Clear();
    }
}

internal sealed class DefaultEndpointSnapshot : IDisposable
{
    private const int EndpointNotFoundHResult = unchecked((int)0x80070490);

    private readonly MMDeviceEnumerator _enumerator;
    private readonly Dictionary<(DataFlow Flow, Role Role), string?> _ids;

    private DefaultEndpointSnapshot(MMDeviceEnumerator enumerator,
        Dictionary<(DataFlow Flow, Role Role), string?> ids)
    {
        _enumerator = enumerator;
        _ids = ids;
    }

    public static DefaultEndpointSnapshot Take()
    {
        return TakeStrict();
    }

    public static DefaultEndpointSnapshot TakeStrict()
    {
        return TakeCore();
    }

    private static DefaultEndpointSnapshot TakeCore()
    {
        var enumerator = new MMDeviceEnumerator();
        try
        {
            var ids = new Dictionary<(DataFlow, Role), string?>();
            foreach (var flow in new[] { DataFlow.Render, DataFlow.Capture })
            {
                foreach (var role in new[] { Role.Console, Role.Multimedia, Role.Communications })
                {
                    ids[(flow, role)] = TryGetDefaultId(enumerator, flow, role);
                }
            }
            return new DefaultEndpointSnapshot(enumerator, ids);
        }
        catch
        {
            enumerator.Dispose();
            throw;
        }
    }

    public bool IsUnchanged()
    {
        return IsUnchangedStrict();
    }

    public bool IsUnchangedStrict()
    {
        var unchanged = true;
        foreach (var pair in _ids)
        {
            var current = TryGetDefaultId(_enumerator, pair.Key.Flow, pair.Key.Role);
            if (!StringComparer.Ordinal.Equals(pair.Value, current))
            {
                unchanged = false;
            }
        }
        return unchanged;
    }

    public string CreateDigest(ReadOnlySpan<byte> key)
    {
        var keyCopy = key.ToArray();
        try
        {
            using var hmac = new HMACSHA256(keyCopy);
            foreach (var pair in _ids.OrderBy(pair => (int)pair.Key.Flow).ThenBy(pair => (int)pair.Key.Role))
            {
                var valueBytes = pair.Value is null ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(pair.Value);
                var header = new byte[7];
                header[0] = checked((byte)(int)pair.Key.Flow);
                header[1] = checked((byte)(int)pair.Key.Role);
                header[2] = pair.Value is null ? (byte)0 : (byte)1;
                BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(3), valueBytes.Length);

                hmac.TransformBlock(header, 0, header.Length, null, 0);
                if (valueBytes.Length > 0)
                {
                    hmac.TransformBlock(valueBytes, 0, valueBytes.Length, null, 0);
                }

                CryptographicOperations.ZeroMemory(header);
                CryptographicOperations.ZeroMemory(valueBytes);
            }

            hmac.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
            var hash = hmac.Hash!;
            try
            {
                return Convert.ToHexString(hash);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(hash);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }
    }

    private static string? TryGetDefaultId(MMDeviceEnumerator enumerator, DataFlow flow, Role role)
    {
        try
        {
            using var device = enumerator.GetDefaultAudioEndpoint(flow, role);
            return device.ID;
        }
        catch (COMException ex) when (ex.HResult == EndpointNotFoundHResult)
        {
            return null;
        }
    }

    public void Dispose() => _enumerator.Dispose();
}
