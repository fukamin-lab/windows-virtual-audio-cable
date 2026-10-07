using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

internal enum NamespaceObservationStage { CandidateOpen, CandidateConfirm, ProcessOpen, ProcessConfirm, Readback }
internal sealed record WitnessedNamespaceCompletion(string NamespaceClass, string? RuntimeVersion,
    NamespaceObservationStage ObservedAt, NamespaceCompletionObservation Completion);

// Managed snapshots only; never holds/reopens a lease or grants admission. Stages are collection
// points, not the instant or actor that caused a break. Unknown names are never published.
internal sealed class WitnessedNamespaceDiagnostics
{
    private const int MaximumObservations = 64;
    private readonly object _gate = new();
    private readonly List<WitnessedNamespaceCompletion> _observations = [];
    private readonly HashSet<NamespaceCompletionObservation> _seen = new(ReferenceEqualityComparer.Instance);
    private NamespaceObservationStage _stage;
    private bool _truncated, _captureUnavailable;
    internal void Mark(NamespaceObservationStage stage) { lock (_gate) _stage = stage; }

    internal void Capture(string logicalId, NamespaceCompletionObservation? completion)
    {
        if (completion is null) return;
        lock (_gate)
        {
            if (_seen.Contains(completion)) return;
            if (_observations.Count == MaximumObservations) { _truncated = true; return; }
            var scope = Classify(logicalId);
            _seen.Add(completion);
            _observations.Add(new(scope.Class, scope.Version, _stage, completion));
        }
    }
    internal void Capture(IEnumerable<IFixedFileIdentityLease> leases)
    {
        foreach (var lease in leases)
        {
            try { Capture(lease.Identity.LogicalId, lease.NamespaceCompletion); }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            { lock (_gate) _captureUnavailable = true; }
        }
    }
    internal void Capture(string logicalId, IDirectoryNamespaceLease? lease)
    {
        try { Capture(logicalId, lease?.Completion); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { lock (_gate) _captureUnavailable = true; }
    }
    internal IReadOnlyList<WitnessedNamespaceCompletion> Observations
    { get { lock (_gate) return _observations.ToArray(); } }
    internal object PublicDetails
    {
        get
        {
            lock (_gate) return new {
                diagnosticOnly = true, liveAdmission = false, actorIdentified = false,
                completionStatus = _observations.Count == 0 ? "not_observed" : "observed",
                truncated = _truncated, captureUnavailable = _captureUnavailable,
                observations = _observations.Select(x => new {
                    namespaceClass = x.NamespaceClass, runtimeVersion = x.RuntimeVersion,
                    observedAt = x.ObservedAt.ToString(), completion = x.Completion,
                }).ToArray(),
            };
        }
    }
    internal static (string Class, string? Version) Classify(string logicalId)
    {
        foreach (var item in new[] { ("witnessed/dotnet/host/fxr/", "dotnet_hostfxr"),
            ("witnessed/dotnet/shared/Microsoft.NETCore.App/", "dotnet_runtime") })
        {
            if (!logicalId.StartsWith(item.Item1, StringComparison.Ordinal)) continue;
            string rest = logicalId[item.Item1.Length..];
            if (rest == "membership") return (item.Item2 + "_parent", null);
            string[] parts = rest.Split('/');
            // No arbitrary subdirectory names, build suffixes or long numeric strings.
            if (parts.Length == 2 && parts[1] == "membership" && parts[0].Length <= 32)
            {
                var version = parts[0].Split('.');
                if (version.Length is >= 2 and <= 4 && version.All(x => x.Length is >= 1 and <= 9 &&
                    x.All(c => c is >= '0' and <= '9')))
                    return (item.Item2, parts[0]);
            }
            return ("other", null);
        }
        return logicalId switch {
            "witnessed/output/exact-membership" => ("live_audio_output", null),
            "witnessed/cwd/membership" => ("working_directory", null),
            "witnessed-candidate/dir/driver/out/package/Release/Package" => ("candidate_release_package", null),
            "witnessed-candidate/dir/driver/out/package/Debug/Package" => ("candidate_debug_package", null),
            _ => ("other", null),
        };
    }
    internal static string PublicReason(string reason) => reason.Split(':')[0] switch {
        "candidate_custody_invalid" => "candidate_custody_invalid",
        "candidate_namespace_invalid" => "candidate_namespace_invalid",
        "witnessed_process_custody_invalid" => "witnessed_process_custody_invalid",
        "witnessed_process_identity_rejected" => "witnessed_process_identity_rejected",
        "witnessed_process_identity_invalid" => "witnessed_process_identity_invalid",
        "candidate_tooling_binding_mismatch" => "candidate_tooling_binding_mismatch",
        _ => "process_custody_readback_rejected",
    };
}
