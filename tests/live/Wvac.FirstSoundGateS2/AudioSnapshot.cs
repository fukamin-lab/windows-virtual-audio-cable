using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using NAudio.CoreAudioApi;

namespace Wvac.FirstSoundGateS2;

internal sealed record DefaultRoleObservation(DataFlow Flow, Role Role, bool Present,
    string? EndpointId);
internal sealed record InventoryObservation(DataFlow Flow, DeviceState State, string EndpointId,
    string? StableName);
internal sealed record ControlObservation(DataFlow Flow, string EndpointId, bool Readable,
    int VolumeBasisPoints, bool Mute, double? ExactVolume = null);

internal sealed class AudioSnapshot
{
    private const string DigestDomain = "WVAC_FIRST_SOUND_GATE_S2_AUDIO_SNAPSHOT_V1";
    private const int NoDeviceHResult = unchecked((int)0x80070490);

    private static readonly DataFlow[] Flows = [DataFlow.Render, DataFlow.Capture];
    private static readonly Role[] Roles = [Role.Console, Role.Multimedia, Role.Communications];
    private static readonly DeviceState[] States =
    [
        DeviceState.Active,
        DeviceState.Disabled,
        DeviceState.NotPresent,
        DeviceState.Unplugged,
    ];

    private readonly IReadOnlyList<DefaultRoleObservation> _defaults;
    private readonly IReadOnlyList<InventoryObservation> _inventory;
    private readonly IReadOnlyList<ControlObservation> _controls;

    private AudioSnapshot(IReadOnlyList<DefaultRoleObservation> defaults,
        IReadOnlyList<InventoryObservation> inventory,
        IReadOnlyList<ControlObservation> controls)
    {
        _defaults = defaults;
        _inventory = inventory;
        _controls = controls;
    }

    internal static AudioSnapshot Take()
    {
        List<DefaultRoleObservation> defaults = [];
        List<InventoryObservation> inventory = [];
        List<ControlObservation> controls = [];
        HashSet<(DataFlow, string)> observed = [];

        using MMDeviceEnumerator enumerator = new();
        foreach (DataFlow flow in Flows)
        {
            foreach (Role role in Roles)
            {
                try
                {
                    using MMDevice endpoint = enumerator.GetDefaultAudioEndpoint(flow, role);
                    defaults.Add(new DefaultRoleObservation(flow, role, true,
                        RequireEndpointId(endpoint)));
                }
                catch (COMException exception) when (exception.HResult == NoDeviceHResult)
                {
                    defaults.Add(new DefaultRoleObservation(flow, role, false, null));
                }
            }

            foreach (DeviceState state in States)
            {
                foreach (MMDevice endpoint in enumerator.EnumerateAudioEndPoints(flow, state))
                {
                    using (endpoint)
                    {
                        if (endpoint.State != state)
                        {
                            throw new GateS2Exception("audio_state_changed_during_capture");
                        }
                        string endpointId = RequireEndpointId(endpoint);
                        if (!observed.Add((flow, endpointId)))
                        {
                            throw new GateS2Exception("audio_identity_duplicate");
                        }
                        inventory.Add(new InventoryObservation(flow, state, endpointId,
                            ReadStableName(endpoint, state)));
                        if (state == DeviceState.Active)
                        {
                            controls.Add(ReadControl(flow, endpoint, endpointId));
                        }
                    }
                }
            }
        }
        return new AudioSnapshot(defaults, inventory, controls);
    }

    // A strict private ordinary-audio preparation primitive. It does not issue readiness,
    // prove target absence or select target controls, and never writes an endpoint property.
    internal WitnessedAudioBaseline WitnessedBaseline() => WitnessedBaseline(_defaults, _controls);
    internal WitnessedOwnershipAudioFrame OwnershipFrame() =>
        WitnessedOwnershipAudioFrame.From(_defaults, _inventory, _controls);
    internal static WitnessedAudioBaseline WitnessedBaseline(
        IReadOnlyList<DefaultRoleObservation> defaults, IReadOnlyList<ControlObservation> controls)
    {
        if (defaults.Count != 6 || defaults.Any(x => !x.Present || x.EndpointId is null) ||
            controls.Any(x => !x.Readable || x.VolumeBasisPoints is < 0 or > 10000 ||
                x.ExactVolume is not double exact || !double.IsFinite(exact) || exact is < 0 or > 1) ||
            defaults.Any(x => x.Flow is not (DataFlow.Render or DataFlow.Capture) ||
                x.Role is not (Role.Console or Role.Multimedia or Role.Communications)))
            throw new GateS2Exception("witnessed_ordinary_audio_unreadable");
        var result = new WitnessedAudioBaseline(defaults.Select(x => new WitnessedDefaultRole(
            x.Flow == DataFlow.Render ? "playback" : "recording", x.Role switch {
                Role.Console => "console", Role.Multimedia => "multimedia", _ => "communications" }, x.EndpointId!)).ToArray(),
            controls.Select(x => new WitnessedOrdinaryControl(x.EndpointId, x.ExactVolume!.Value, x.Mute)).ToArray());
        result.Validate(); return result;
    }

    internal object PublicDetails(ReadOnlySpan<byte> key)
    {
        string defaultsDigest = CreateDigest(key, "defaults", hmac =>
        {
            foreach (DefaultRoleObservation item in _defaults
                         .OrderBy(item => (int)item.Flow).ThenBy(item => (int)item.Role))
            {
                AppendInt32(hmac, (int)item.Flow);
                AppendInt32(hmac, (int)item.Role);
                AppendBoolean(hmac, item.Present);
                AppendNullableString(hmac, item.EndpointId);
            }
        });
        string inventoryDigest = CreateDigest(key, "inventory", hmac =>
        {
            foreach (InventoryObservation item in _inventory
                         .OrderBy(item => (int)item.Flow)
                         .ThenBy(item => (int)item.State)
                         .ThenBy(item => item.EndpointId, StringComparer.Ordinal))
            {
                AppendInt32(hmac, (int)item.Flow);
                AppendInt32(hmac, (int)item.State);
                AppendString(hmac, item.EndpointId);
                AppendNullableString(hmac, item.StableName);
            }
        });
        string controlsDigest = CreateDigest(key, "controls", hmac =>
        {
            foreach (ControlObservation item in _controls
                         .OrderBy(item => (int)item.Flow)
                         .ThenBy(item => item.EndpointId, StringComparer.Ordinal))
            {
                AppendInt32(hmac, (int)item.Flow);
                AppendString(hmac, item.EndpointId);
                AppendBoolean(hmac, item.Readable);
                AppendInt32(hmac, item.VolumeBasisPoints);
                AppendBoolean(hmac, item.Mute);
            }
        });

        int readable = _controls.Count(item => item.Readable);
        return new
        {
            defaultRoleCount = _defaults.Count,
            defaultRolePresentCount = _defaults.Count(item => item.Present),
            defaultsDigest,
            inventoryCount = _inventory.Count,
            inventoryDigest,
            activeEndpointCount = _controls.Count,
            volumeMuteReadableCount = readable,
            volumeMuteUnreadableCount = _controls.Count - readable,
            controlsDigest,
            rawIdentityEmitted = false,
            audioSettingsMutated = false,
        };
    }

    private static ControlObservation ReadControl(DataFlow flow, MMDevice endpoint,
        string endpointId)
    {
        try
        {
            float scalar = endpoint.AudioEndpointVolume.MasterVolumeLevelScalar;
            bool mute = endpoint.AudioEndpointVolume.Mute;
            if (!float.IsFinite(scalar) || scalar < 0.0f || scalar > 1.0f)
            {
                throw new GateS2Exception("audio_control_invalid");
            }
            int basisPoints = checked((int)Math.Round(scalar * 10_000.0f,
                MidpointRounding.AwayFromZero));
            return new ControlObservation(flow, endpointId, true, basisPoints, mute, scalar);
        }
        catch (Exception exception) when (exception is COMException or InvalidOperationException)
        {
            return new ControlObservation(flow, endpointId, false, -1, false);
        }
    }

    private static string RequireEndpointId(MMDevice endpoint)
    {
        string id = endpoint.ID;
        if (string.IsNullOrWhiteSpace(id) || id.Length > 4096)
        {
            throw new GateS2Exception("audio_identity_invalid");
        }
        return id;
    }

    private static string? ReadStableName(MMDevice endpoint, DeviceState state)
    {
        foreach (PropertyKey key in new[]
                 {
                     PropertyKeys.PKEY_Device_DeviceDesc,
                     PropertyKeys.PKEY_DeviceInterface_FriendlyName,
                     PropertyKeys.PKEY_Device_FriendlyName,
                 })
        {
            try
            {
                if (endpoint.Properties.TryGetValue<string>(key, out string? value) &&
                    !string.IsNullOrEmpty(value))
                {
                    return value;
                }
            }
            catch (COMException) when (state == DeviceState.NotPresent)
            {
                return null;
            }
        }
        return null;
    }

    private static string CreateDigest(ReadOnlySpan<byte> key, string kind,
        Action<IncrementalHash> append)
    {
        byte[] keyCopy = key.ToArray();
        try
        {
            using IncrementalHash hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256,
                keyCopy);
            AppendString(hmac, DigestDomain);
            AppendString(hmac, kind);
            append(hmac);
            byte[] digest = hmac.GetHashAndReset();
            try { return Convert.ToHexString(digest).ToLowerInvariant(); }
            finally { CryptographicOperations.ZeroMemory(digest); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }
    }

    private static void AppendNullableString(IncrementalHash hmac, string? value)
    {
        AppendBoolean(hmac, value is not null);
        if (value is not null) AppendString(hmac, value);
    }

    private static void AppendBoolean(IncrementalHash hmac, bool value)
    {
        Span<byte> encoded = stackalloc byte[1];
        encoded[0] = value ? (byte)1 : (byte)0;
        hmac.AppendData(encoded);
        CryptographicOperations.ZeroMemory(encoded);
    }

    private static void AppendString(IncrementalHash hmac, string value)
    {
        byte[] encoded = Encoding.UTF8.GetBytes(value);
        try
        {
            AppendInt32(hmac, encoded.Length);
            hmac.AppendData(encoded);
        }
        finally { CryptographicOperations.ZeroMemory(encoded); }
    }

    private static void AppendInt32(IncrementalHash hmac, int value)
    {
        Span<byte> encoded = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(encoded, value);
        hmac.AppendData(encoded);
        CryptographicOperations.ZeroMemory(encoded);
    }
}
