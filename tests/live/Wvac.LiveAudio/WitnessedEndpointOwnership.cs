using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NAudio.CoreAudioApi;

namespace Wvac.LiveAudio;

// Private preparation input: all ordinary endpoint IDs, including inactive endpoints,
// and exactly six observed default roles. This reader does not attest their controls.
internal sealed record OwnershipDefaultRole(DataFlow Flow, Role Role, string EndpointId);
internal sealed record OwnershipOrdinaryBaseline(
    IReadOnlyList<OwnershipDefaultRole> Defaults, IReadOnlyList<string> EndpointIds)
{
    internal OwnershipOrdinaryBaseline Freeze()
    {
        if (Defaults.Count != 6 || EndpointIds.Count is < 1 or > 4096 ||
            EndpointIds.Any(id => !ValidId(id)) ||
            EndpointIds.Distinct(StringComparer.OrdinalIgnoreCase).Count() != EndpointIds.Count ||
            Defaults.Any(x => x.Flow is not (DataFlow.Render or DataFlow.Capture) ||
                x.Role is not (Role.Console or Role.Multimedia or Role.Communications) ||
                !ValidId(x.EndpointId) ||
                !EndpointIds.Contains(x.EndpointId, StringComparer.OrdinalIgnoreCase)) ||
            Defaults.Select(x => (x.Flow, x.Role)).Distinct().Count() != 6)
            throw new InvalidOperationException("ownership_ordinary_baseline_invalid");
        return new(Array.AsReadOnly(Defaults.ToArray()), Array.AsReadOnly(EndpointIds.ToArray()));
    }

    internal static bool ValidId(string id) => !string.IsNullOrWhiteSpace(id) &&
        id.Length <= 4096 && !id.Contains('\0');
    public override string ToString() => nameof(OwnershipOrdinaryBaseline);
}

internal sealed record OwnershipControl(string EndpointId, double Volume, bool Muted);
internal sealed record OwnershipCapture(RootAttestationSnapshot BeforeRoot,
    RootAttestationSnapshot AfterRoot, long EpochBefore, long EpochAfter,
    IReadOnlyList<EndpointAttestationSnapshot> Inventory,
    IReadOnlyList<OwnershipDefaultRole> Defaults, IReadOnlyList<OwnershipControl> Controls);

// No setter, process launcher, endpoint object or signature/package assertion can escape this port.
internal interface IWitnessedOwnershipSource : IDisposable
{
    long Epoch { get; }
    OwnershipCapture Capture();
}

internal sealed record WitnessedTargetObservation(EndpointRole Role, string EndpointId,
    string IdentityHmacSha256, double Volume, bool Muted)
{
    public override string ToString() => nameof(WitnessedTargetObservation);
}

internal sealed record WitnessedOwnershipObservation(
    IReadOnlyList<WitnessedTargetObservation> Targets)
{
    public override string ToString() => nameof(WitnessedOwnershipObservation);
}

internal sealed class WitnessedEndpointOwnershipLease : IDisposable
{
    internal const string IdentityDomain = "WVAC_WITNESSED_ENDPOINT_OWNERSHIP_V1";
    private readonly object _sync = new();
    private readonly EndpointAttestationSelector _selector;
    private readonly OwnershipOrdinaryBaseline _ordinary;
    private readonly IWitnessedOwnershipSource _source;
    private readonly byte[] _key;
    private readonly long _initialEpoch;
    private readonly RootAttestationSnapshot _initialRoot;
    private readonly IReadOnlyList<string> _identities;
    private bool _revoked;
    private bool _disposed;
    public string FailureReason { get; private set; } = "none";

    private WitnessedEndpointOwnershipLease(EndpointAttestationSelector selector,
        OwnershipOrdinaryBaseline ordinary, IWitnessedOwnershipSource source, byte[] key,
        long initialEpoch, RootAttestationSnapshot initialRoot, IReadOnlyList<string> identities)
    {
        _selector = selector; _ordinary = ordinary; _source = source; _key = key;
        _initialEpoch = initialEpoch; _initialRoot = initialRoot; _identities = identities;
    }

    internal static bool TryOpenNative(EndpointAttestationSelector selector,
        OwnershipOrdinaryBaseline ordinary, ReadOnlySpan<byte> key,
        out WitnessedEndpointOwnershipLease lease, out string failure)
    {
        lease = default!;
        // Reject malformed input before creating a COM enumerator or notification registration.
        if (!TryValidateInput(selector, ordinary, key, out var frozen, out failure)) return false;
        try
        {
            return TryOpenCore(selector, frozen, new WindowsWitnessedOwnershipSource(selector),
                key, out lease, out failure);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { failure = "ownership_native_query_failure"; return false; }
    }

    // Only used by the software selftest. It cannot create an OS mutation or a live token.
    internal static bool TryOpenForSoftwareTest(EndpointAttestationSelector selector,
        OwnershipOrdinaryBaseline ordinary, IWitnessedOwnershipSource source,
        ReadOnlySpan<byte> key, out WitnessedEndpointOwnershipLease lease, out string failure)
    {
        lease = default!;
        if (!TryValidateInput(selector, ordinary, key, out var frozen, out failure))
        { source.Dispose(); return false; }
        return TryOpenCore(selector, frozen, source, key, out lease, out failure);
    }

    private static bool TryValidateInput(EndpointAttestationSelector selector,
        OwnershipOrdinaryBaseline ordinary, ReadOnlySpan<byte> key,
        out OwnershipOrdinaryBaseline frozen, out string failure)
    {
        frozen = default!; failure = "ownership_input_invalid";
        try
        {
            if (key.Length != 32) return false;
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(new {
                schema = EndpointAttestationSelectorCodec.Schema, runId = selector.RunId,
                deviceInstanceId = selector.DeviceInstanceId, publishedInf = selector.PublishedInf });
            try
            {
                if (!EndpointAttestationSelectorCodec.TryParse(json, out var parsed, out _) ||
                    parsed != selector) return false;
            }
            finally { CryptographicOperations.ZeroMemory(json); }
            frozen = ordinary.Freeze(); failure = "none"; return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    private static bool TryOpenCore(EndpointAttestationSelector selector,
        OwnershipOrdinaryBaseline ordinary, IWitnessedOwnershipSource source,
        ReadOnlySpan<byte> key, out WitnessedEndpointOwnershipLease lease, out string failure)
    {
        lease = default!; failure = "ownership_native_query_failure";
        byte[] ownedKey = key.ToArray(); bool transferred = false;
        try
        {
            long epoch = source.Epoch;
            var capture = source.Capture();
            if (!TryObserve(selector, ordinary, capture, epoch, ownedKey,
                    out var observation, out failure) || source.Epoch != epoch)
            { if (failure == "none") failure = "ownership_notification_churn"; return false; }
            lease = new(selector, ordinary, source, ownedKey, epoch, capture.AfterRoot,
                Array.AsReadOnly(observation.Targets.Select(x => x.IdentityHmacSha256).ToArray()));
            transferred = true; return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { failure = "ownership_native_query_failure"; return false; }
        finally
        {
            if (!transferred)
            {
                CryptographicOperations.ZeroMemory(ownedKey);
                source.Dispose();
            }
        }
    }

    internal bool TryRead(out WitnessedOwnershipObservation observation)
    {
        lock (_sync)
        {
            observation = default!;
            if (_disposed || _revoked) return false;
            try
            {
                if (_source.Epoch != _initialEpoch) return Revoke("ownership_notification_churn");
                var capture = _source.Capture();
                if (!WindowsEndpointAttestationCollector.RootSnapshotsEqual(_initialRoot,
                        capture.BeforeRoot) ||
                    !WindowsEndpointAttestationCollector.RootSnapshotsEqual(_initialRoot,
                        capture.AfterRoot)) return Revoke("ownership_identity_changed");
                if (!TryObserve(_selector, _ordinary, capture, _initialEpoch, _key,
                        out var current, out var failure)) return Revoke(failure);
                if (!current.Targets.Select(x => x.IdentityHmacSha256).SequenceEqual(_identities,
                        StringComparer.Ordinal)) return Revoke("ownership_identity_changed");
                if (_source.Epoch != _initialEpoch) return Revoke("ownership_notification_churn");
                observation = current; return true;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            { return Revoke("ownership_native_query_failure"); }
        }
    }

    private bool Revoke(string failure) { _revoked = true; FailureReason = failure; return false; }

    private static bool TryObserve(EndpointAttestationSelector selector,
        OwnershipOrdinaryBaseline ordinary, OwnershipCapture capture, long epoch,
        ReadOnlySpan<byte> key, out WitnessedOwnershipObservation observation, out string failure)
    {
        observation = default!; failure = "ownership_notification_churn";
        if (capture.EpochBefore != epoch || capture.EpochAfter != epoch) return false;
        failure = "ownership_identity_changed";
        if (!WindowsEndpointAttestationCollector.RootSnapshotsEqual(capture.BeforeRoot,
                capture.AfterRoot)) return false;
        var identity = EndpointOwnershipContractValidator.Validate(selector, capture.AfterRoot,
            capture.Inventory);
        failure = "ownership_" + identity.FailureReason.ToWireValue();
        if (!identity.Matched) return false;
        var targets = identity.TargetEndpoints;
        failure = "ownership_ordinary_or_default_mismatch";
        if (targets.Any(x => ordinary.EndpointIds.Contains(x.EndpointId,
                StringComparer.OrdinalIgnoreCase)) || capture.Defaults.Count != 6 ||
            !capture.Defaults.OrderBy(x => (int)x.Flow).ThenBy(x => (int)x.Role)
                .Zip(ordinary.Defaults.OrderBy(x => (int)x.Flow).ThenBy(x => (int)x.Role))
                .All(pair => pair.First.Flow == pair.Second.Flow &&
                    pair.First.Role == pair.Second.Role && StringComparer.OrdinalIgnoreCase.Equals(
                        pair.First.EndpointId, pair.Second.EndpointId)) ||
            capture.Inventory.Any(x => !OwnershipOrdinaryBaseline.ValidId(x.EndpointId)) ||
            capture.Inventory.Select(x => x.EndpointId).Distinct(StringComparer.OrdinalIgnoreCase)
                .Count() != capture.Inventory.Count ||
            !capture.Inventory.Select(x => x.EndpointId).ToHashSet(StringComparer.OrdinalIgnoreCase)
                .SetEquals(ordinary.EndpointIds.Concat(targets.Select(x => x.EndpointId)))) return false;
        failure = "ownership_control_unreadable";
        if (capture.Controls.Count != 4 || capture.Controls.Any(x => !double.IsFinite(x.Volume) ||
                x.Volume is < 0 or > 1) || capture.Controls.Select(x => x.EndpointId)
                .Distinct(StringComparer.OrdinalIgnoreCase).Count() != 4 ||
            !capture.Controls.Select(x => x.EndpointId).ToHashSet(StringComparer.OrdinalIgnoreCase)
                .SetEquals(targets.Select(x => x.EndpointId))) return false;
        var observations = new List<WitnessedTargetObservation>(4);
        foreach (var contract in EndpointAttestationContract.Roles)
        {
            var target = targets.Single(x => x.ReferenceString.Value == contract.ReferenceString);
            var control = capture.Controls.Single(x => StringComparer.OrdinalIgnoreCase.Equals(
                x.EndpointId, target.EndpointId));
            observations.Add(new(contract.Role, target.EndpointId,
                CreateIdentityHmac(selector, capture.AfterRoot, target, key), control.Volume,
                control.Muted));
        }
        observation = new(Array.AsReadOnly(observations.ToArray())); failure = "none"; return true;
    }

    // All fields below have already passed the strict shared identity/policy/format contract.
    // Volume, mute and localized text deliberately cannot alter ownership identity.
    private static string CreateIdentityHmac(EndpointAttestationSelector selector,
        RootAttestationSnapshot root, EndpointAttestationSnapshot target, ReadOnlySpan<byte> key)
    {
        byte[] copy = key.ToArray();
        try
        {
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, copy);
            foreach (string value in new[] { IdentityDomain, selector.RunId,
                         root.DeviceInstanceId.ToUpperInvariant(), selector.PublishedInf.ToUpperInvariant(),
                         root.ContainerId.Value.ToString("D"), root.HardwareIds.Value[0].ToUpperInvariant(),
                         root.MatchingDeviceId.Value.ToUpperInvariant(), root.ClassName.Value.ToUpperInvariant(),
                         root.ServiceName.Value.ToUpperInvariant(), root.ProviderName.Value,
                         root.DriverInfPath.Value.ToUpperInvariant(), target.ReferenceString.Value,
                         target.EndpointId.ToUpperInvariant(), target.FilterId.ToUpperInvariant(),
                         target.EndpointContainerId.Value.ToString("D"),
                         target.FilterInstanceId.Value.ToUpperInvariant(),
                         target.FilterContainerId.Value.ToString("D"),
                         target.InterfaceClassGuid.Value.ToString("D"),
                         target.ConnectorSubtype.ToString("D") }) Append(hmac, value);
            Span<byte> bytes = stackalloc byte[4];
            foreach (uint value in new[] { root.Status, root.ProblemNumber, (uint)target.State,
                         (uint)target.Flow, target.ConnectorCount, target.ConnectorConnected ? 1u : 0u,
                         target.NeverDefaultPolicy.Value, target.EventDrivenPolicy.Value,
                         target.FormatSupported ? 1u : 0u })
            {
                BinaryPrimitives.WriteUInt32LittleEndian(bytes, value); hmac.AppendData(bytes);
            }
            byte[] digest = hmac.GetHashAndReset();
            try { return Convert.ToHexString(digest).ToLowerInvariant(); }
            finally { CryptographicOperations.ZeroMemory(digest); }
        }
        finally { CryptographicOperations.ZeroMemory(copy); }
    }

    private static void Append(IncrementalHash hash, string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        try
        {
            Span<byte> length = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(length, bytes.Length);
            hash.AppendData(length); hash.AppendData(bytes);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true; _revoked = true; FailureReason = "ownership_disposed";
            try { _source.Dispose(); }
            finally { CryptographicOperations.ZeroMemory(_key); }
        }
    }
}

// Native read-only custody. The same four MMDevice objects and notification registration
// survive across observations; changed membership is never healed by reacquiring targets.
internal sealed class WindowsWitnessedOwnershipSource : IWitnessedOwnershipSource
{
    private readonly EndpointAttestationSelector _selector;
    private readonly MMDeviceEnumerator _enumerator = new();
    private readonly EndpointNotificationEpoch _notifications = new();
    private readonly Dictionary<string, MMDevice> _held = new(StringComparer.OrdinalIgnoreCase);
    private bool _captured;
    private bool _registered;
    private bool _disposed;
    public long Epoch => _notifications.Epoch;

    internal WindowsWitnessedOwnershipSource(EndpointAttestationSelector selector)
    {
        _selector = selector;
        try
        {
            if (_enumerator.RegisterEndpointNotificationCallback(_notifications) < 0)
                throw new InvalidOperationException("ownership_notification_registration_failed");
            _registered = true;
        }
        catch { _enumerator.Dispose(); throw; }
    }

    public OwnershipCapture Capture()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        long before = Epoch;
        var rootBefore = ReadRoot();
        List<EndpointAttestationSnapshot> inventory = [];
        foreach (var flow in new[] { DataFlow.Render, DataFlow.Capture })
        {
            foreach (var device in _enumerator.EnumerateAudioEndPoints(flow, DeviceState.All))
            {
                bool retained = false;
                try
                {
                    var container = WindowsEndpointAttestationCollector.ReadEndpointContainer(device);
                    if (container.Present && container.TypeExact &&
                        rootBefore.ContainerId.Present && rootBefore.ContainerId.TypeExact &&
                        container.Value == rootBefore.ContainerId.Value)
                    {
                        if (!_captured)
                        {
                            if (_held.Count >= 4)
                                throw new InvalidOperationException("ownership_extra_target");
                            // Capture before retaining. Duplicate identity is a query failure,
                            // and every earlier retained object is still disposed by the lease.
                            var target = WindowsEndpointAttestationCollector.CaptureEndpointIdentity(
                                device, flow, _enumerator);
                            _held.Add(device.ID, device); retained = true; inventory.Add(target);
                        }
                        else if (_held.TryGetValue(device.ID, out var held))
                            inventory.Add(WindowsEndpointAttestationCollector.CaptureEndpointIdentity(
                                held, flow, _enumerator));
                        else inventory.Add(WindowsEndpointAttestationCollector.ShallowEndpoint(device,
                            flow, container));
                    }
                    else inventory.Add(WindowsEndpointAttestationCollector.ShallowEndpoint(device,
                        flow, container));
                }
                finally { if (!retained) device.Dispose(); }
            }
        }
        _captured = true;
        List<OwnershipDefaultRole> defaults = [];
        foreach (var flow in new[] { DataFlow.Render, DataFlow.Capture })
            foreach (var role in new[] { Role.Console, Role.Multimedia, Role.Communications })
            {
                using var endpoint = _enumerator.GetDefaultAudioEndpoint(flow, role);
                defaults.Add(new(flow, role, endpoint.ID));
            }
        var controls = ReadControls();
        // Scalar and mute have separate getters. Reject a changing two-pass sample;
        // a later TryRead may observe new controls only while identity remains held.
        if (!controls.SequenceEqual(ReadControls()))
            throw new InvalidOperationException("ownership_controls_changed_during_capture");
        var rootAfter = ReadRoot();
        return new(rootBefore, rootAfter, before, Epoch, inventory, defaults, controls);
    }

    private IReadOnlyList<OwnershipControl> ReadControls()
    {
        List<OwnershipControl> controls = [];
        foreach (var device in _held.Values)
        {
            var volume = device.AudioEndpointVolume;
            controls.Add(new(device.ID, volume.MasterVolumeLevelScalar, volume.Mute));
        }
        return controls;
    }

    private RootAttestationSnapshot ReadRoot()
    {
        if (!WindowsEndpointAttestationCollector.TryReadRoot(_selector, out var root, out _))
            throw new InvalidOperationException("ownership_root_unreadable");
        return root;
    }

    public void Dispose()
    {
        if (_disposed) return; _disposed = true;
        try
        {
            if (_registered) _enumerator.UnregisterEndpointNotificationCallback(_notifications);
        }
        finally
        {
            try
            {
                foreach (var device in _held.Values)
                {
                    try { device.Dispose(); }
                    catch (Exception ex) when (ex is not OutOfMemoryException) { }
                }
                _held.Clear();
            }
            finally { _enumerator.Dispose(); }
        }
    }
}
