using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using NAudio.CoreAudioApi;

namespace Wvac.LiveAudio;

internal enum SnapshotIdentityKind
{
    Unknown = 0,
    DeviceDescription = 1,
    InterfaceFriendlyName = 2,
    EndpointFriendlyName = 3
}

internal sealed record SnapshotIdentity(SnapshotIdentityKind Kind, string? Value);

internal sealed record AudioInventoryEntry(
    DataFlow Flow,
    DeviceState State,
    string EndpointId,
    SnapshotIdentity Identity);

internal sealed class EndpointCountVector
{
    public int Active { get; private set; }
    public int Disabled { get; private set; }
    public int NotPresent { get; private set; }
    public int Unplugged { get; private set; }
    public int Total { get; private set; }

    public object PublicDetails => new
    {
        Active,
        Disabled,
        NotPresent,
        Unplugged,
        Total
    };

    public void Observe(DeviceState state)
    {
        switch (state)
        {
            case DeviceState.Active:
                Active++;
                break;
            case DeviceState.Disabled:
                Disabled++;
                break;
            case DeviceState.NotPresent:
                NotPresent++;
                break;
            case DeviceState.Unplugged:
                Unplugged++;
                break;
            default:
                throw new InvalidOperationException("Unexpected endpoint state.");
        }
        Total++;
    }
}

internal sealed class AudioInventorySnapshot
{
    private const int NoSuchDeviceInstanceHResult = unchecked((int)0xE000020B);
    private const string DigestDomain = "WVAC_AUDIO_INVENTORY_SNAPSHOT_V1";

    private static readonly DataFlow[] CapturedFlows =
    {
        DataFlow.Render,
        DataFlow.Capture
    };

    private static readonly DeviceState[] CapturedStates =
    {
        DeviceState.Active,
        DeviceState.Disabled,
        DeviceState.NotPresent,
        DeviceState.Unplugged
    };

    private readonly IReadOnlyList<AudioInventoryEntry> _entries;
    private readonly IReadOnlyDictionary<DataFlow, EndpointCountVector> _counts;

    private AudioInventorySnapshot(
        IReadOnlyList<AudioInventoryEntry> entries,
        IReadOnlyDictionary<DataFlow, EndpointCountVector> counts)
    {
        _entries = entries;
        _counts = counts;
    }

    public object PublicCounts => new
    {
        Render = _counts[DataFlow.Render].PublicDetails,
        Capture = _counts[DataFlow.Capture].PublicDetails
    };

    public static AudioInventorySnapshot Take()
    {
        var entries = new List<AudioInventoryEntry>();
        var counts = new Dictionary<DataFlow, EndpointCountVector>
        {
            [DataFlow.Render] = new EndpointCountVector(),
            [DataFlow.Capture] = new EndpointCountVector()
        };
        var observedIds = new HashSet<(DataFlow Flow, string EndpointId)>();

        using var enumerator = new MMDeviceEnumerator();
        foreach (var flow in CapturedFlows)
        {
            foreach (var state in CapturedStates)
            {
                // Each flow/state pair is enumerated exactly once. Counts and digest entries are
                // derived from this same capture; no second inventory pass is performed.
                foreach (var device in enumerator.EnumerateAudioEndPoints(flow, state))
                {
                    using (device)
                    {
                        var observedState = device.State;
                        if (observedState != state)
                        {
                            throw new InvalidOperationException("Endpoint state changed during capture.");
                        }

                        var endpointId = device.ID;
                        if (string.IsNullOrEmpty(endpointId) || !observedIds.Add((flow, endpointId)))
                        {
                            throw new InvalidOperationException("Endpoint identity is missing or duplicated.");
                        }

                        entries.Add(new AudioInventoryEntry(
                            flow,
                            observedState,
                            endpointId,
                            ReadStableIdentity(device, observedState)));
                        counts[flow].Observe(observedState);
                    }
                }
            }
        }

        return new AudioInventorySnapshot(entries, counts);
    }

    public string CreateDigest(ReadOnlySpan<byte> key)
    {
        var keyCopy = key.ToArray();
        try
        {
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, keyCopy);
            AppendString(hmac, DigestDomain);
            AppendInt32(hmac, _entries.Count);

            foreach (var entry in _entries
                         .OrderBy(item => (int)item.Flow)
                         .ThenBy(item => (int)item.State)
                         .ThenBy(item => item.EndpointId, StringComparer.Ordinal)
                         .ThenBy(item => (int)item.Identity.Kind)
                         .ThenBy(item => item.Identity.Value, StringComparer.Ordinal))
            {
                AppendInt32(hmac, (int)entry.Flow);
                AppendInt32(hmac, (int)entry.State);
                AppendString(hmac, entry.EndpointId);
                AppendInt32(hmac, (int)entry.Identity.Kind);
                AppendNullableString(hmac, entry.Identity.Value);
            }

            var hash = hmac.GetHashAndReset();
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

    private static SnapshotIdentity ReadStableIdentity(MMDevice device, DeviceState state)
    {
        if (TryReadIdentityProperty(device, PropertyKeys.PKEY_Device_DeviceDesc, state,
                out var deviceDescription))
        {
            return new SnapshotIdentity(SnapshotIdentityKind.DeviceDescription, deviceDescription);
        }
        if (TryReadIdentityProperty(device, PropertyKeys.PKEY_DeviceInterface_FriendlyName, state,
                out var interfaceFriendlyName))
        {
            return new SnapshotIdentity(SnapshotIdentityKind.InterfaceFriendlyName,
                interfaceFriendlyName);
        }
        if (TryReadIdentityProperty(device, PropertyKeys.PKEY_Device_FriendlyName, state,
                out var endpointFriendlyName))
        {
            return new SnapshotIdentity(SnapshotIdentityKind.EndpointFriendlyName,
                endpointFriendlyName);
        }
        return new SnapshotIdentity(SnapshotIdentityKind.Unknown, null);
    }

    private static bool TryReadIdentityProperty(MMDevice device, PropertyKey key,
        DeviceState state, out string? value)
    {
        try
        {
            if (device.Properties.TryGetValue<string>(key, out var propertyValue) &&
                propertyValue is not null)
            {
                value = propertyValue;
                return true;
            }
            value = null;
            return false;
        }
        catch (COMException ex) when (state == DeviceState.NotPresent &&
                                      ex.HResult == NoSuchDeviceInstanceHResult)
        {
            // A stale not-present endpoint can legitimately have no live device instance.
            // It still participates in the digest through flow/state/ID plus Unknown identity.
            value = null;
            return false;
        }
    }

    private static void AppendNullableString(IncrementalHash hmac, string? value)
    {
        Span<byte> presence = stackalloc byte[1];
        presence[0] = value is null ? (byte)0 : (byte)1;
        hmac.AppendData(presence);
        CryptographicOperations.ZeroMemory(presence);
        if (value is not null)
        {
            AppendString(hmac, value);
        }
    }

    private static void AppendString(IncrementalHash hmac, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        try
        {
            AppendInt32(hmac, bytes.Length);
            hmac.AppendData(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static void AppendInt32(IncrementalHash hmac, int value)
    {
        Span<byte> encoded = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(encoded, value);
        hmac.AppendData(encoded);
        CryptographicOperations.ZeroMemory(encoded);
    }
}
