using NAudio.CoreAudioApi;

namespace Wvac.LiveAudio;

// These are private-data API values, never a signature, mutation or admission capability.
public sealed record WitnessedOwnershipDefault(string Flow, string Role, string EndpointId)
{
    public override string ToString() => nameof(WitnessedOwnershipDefault);
}

public sealed class WitnessedOwnershipTarget
{
    public string Role { get; }
    public string EndpointId { get; }
    public string IdentityHmacSha256 { get; }
    public double Volume { get; }
    public bool Muted { get; }
    internal WitnessedOwnershipTarget(WitnessedTargetObservation value)
    {
        Role = value.Role switch {
            EndpointRole.CableAPlayback => "a_playback", EndpointRole.CableARecording => "a_recording",
            EndpointRole.CableBPlayback => "b_playback", EndpointRole.CableBRecording => "b_recording",
            _ => throw new InvalidOperationException("ownership_role_invalid") };
        EndpointId = value.EndpointId; IdentityHmacSha256 = value.IdentityHmacSha256;
        Volume = value.Volume; Muted = value.Muted;
    }
    public override string ToString() => nameof(WitnessedOwnershipTarget);
}

// The sole public bridge exposes read-only native observations. It does not grant S2
// access to the rest of LiveAudio's internal endpoint/streaming/mutation vocabulary.
public sealed class WitnessedOwnershipReader : IDisposable
{
    private readonly WitnessedEndpointOwnershipLease _lease;
    private WitnessedOwnershipReader(WitnessedEndpointOwnershipLease lease) => _lease = lease;
    public string FailureReason => _lease.FailureReason;

    public static bool TryOpenNative(string runId, string acquiredPublishedInf,
        IReadOnlyList<WitnessedOwnershipDefault> defaults, IReadOnlyList<string> ordinaryEndpointIds,
        ReadOnlySpan<byte> key, out WitnessedOwnershipReader reader, out string failure)
    {
        reader = default!; failure = "ownership_input_invalid";
        WitnessedEndpointOwnershipLease? lease = null;
        try
        {
            if (defaults.Count != 6 || ordinaryEndpointIds.Count is < 1 or > 4096) return false;
            var copied = defaults.ToArray();
            var roles = copied.Select(x => new OwnershipDefaultRole(x.Flow switch {
                "playback" => DataFlow.Render, "recording" => DataFlow.Capture,
                _ => throw new InvalidOperationException("ownership_default_flow_invalid") },
                x.Role switch {
                    "console" => NAudio.CoreAudioApi.Role.Console,
                    "multimedia" => NAudio.CoreAudioApi.Role.Multimedia,
                    "communications" => NAudio.CoreAudioApi.Role.Communications,
                    _ => throw new InvalidOperationException("ownership_default_role_invalid") },
                x.EndpointId)).ToArray();
            var selector = new EndpointAttestationSelector(runId,
                EndpointAttestationSelectorCodec.DeriveDeviceInstanceId(runId), acquiredPublishedInf);
            if (!WitnessedEndpointOwnershipLease.TryOpenNative(selector,
                    new(roles, ordinaryEndpointIds.ToArray()), key, out lease, out failure)) return false;
            reader = new(lease); lease = null; return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
        finally { lease?.Dispose(); }
    }

    public bool TryRead(out IReadOnlyList<WitnessedOwnershipTarget> targets)
    {
        targets = default!;
        if (!_lease.TryRead(out var observation)) return false;
        targets = Array.AsReadOnly(observation.Targets.Select(x => new WitnessedOwnershipTarget(x)).ToArray());
        return true;
    }
    public void Dispose() => _lease.Dispose();
    public override string ToString() => nameof(WitnessedOwnershipReader);
}
