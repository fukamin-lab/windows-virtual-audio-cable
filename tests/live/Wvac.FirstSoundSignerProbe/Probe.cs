namespace Wvac.FirstSoundSignerProbe;

internal enum SignStage { SilentBefore, Cancel, Approve, SilentAfter }

internal sealed record SignResult(string Stage, uint Status, int SignatureLength,
    bool Verified, bool KeyMatched, string Api);

internal sealed record ProbePropertyFailure(string Property, uint? Expected, uint? Actual);

internal sealed record ProbeResult(string Schema, string CapabilityVerdict, string Reason,
    string? NativeStatus, bool CreationAttempted, string Cleanup, string? CleanupReason,
    string? CleanupStatus, bool RetryProhibited,
    IReadOnlyList<SignResult> SignAttempts, string ProductionAuthority = "NOT_PROVEN",
    string HelloIdentity = "NOT_PROVEN", string TrustedDisplayAndReplay = "NOT_PROVEN",
    ProbePropertyFailure? PropertyFailure = null, string AbsenceObservation = "not_checked",
    string? AbsenceReason = null, string? AbsenceStatus = null);

internal sealed class ProbeFailure(string reason, uint? status = null,
    ProbePropertyFailure? propertyFailure = null) : Exception
{
    internal string Reason { get; } = reason;
    internal uint? Status { get; } = status;
    internal ProbePropertyFailure? PropertyFailure { get; } = propertyFailure;
}

// A bounded diagnostic transaction, not an approval issuer, grant, or production executor.
internal interface IProbeBackend
{
    bool OwnsKey { get; }
    bool CreationAttempted { get; }
    void Preflight();
    void Create();
    void Configure();
    void FinalizeKey();
    void ReadBack();
    SignResult SignInFreshProcess(SignStage stage);
    void DeleteOwnedKey();
    bool IsAbsent();
}

internal sealed class Probe(IProbeBackend backend)
{
    internal const string Provider = "Microsoft Platform Crypto Provider";
    internal const string KeyName = "WVAC.FirstSoundSignerProbe.V1";
    internal const string Challenge = "WVAC_SIGNER_CAPABILITY_PROBE_V1\nSYNTHETIC_ONLY\nNO_EXECUTION_AUTHORITY\n";
    internal const uint SilentContext = 0x80090022;
    internal const uint UserCancelled = 0x80090036;
    private int _attempted;

    internal static string StageName(SignStage stage) => stage switch
    {
        SignStage.SilentBefore => "silent-before",
        SignStage.Cancel => "cancel",
        SignStage.Approve => "approve",
        SignStage.SilentAfter => "silent-after",
        _ => throw new ArgumentOutOfRangeException(nameof(stage)),
    };

    internal ProbeResult Run()
    {
        if (Interlocked.Exchange(ref _attempted, 1) != 0) throw new InvalidOperationException();
        string reason = "sequence_pass";
        string? status = null;
        string cleanup = "not_needed";
        string? cleanupReason = null;
        string? cleanupStatus = null;
        ProbePropertyFailure? propertyFailure = null;
        string absenceObservation = "not_checked";
        string? absenceReason = null;
        string? absenceStatus = null;
        bool passed = false;
        List<SignResult> results = [];
        try
        {
            backend.Preflight();
            backend.Create();
            backend.Configure();
            backend.FinalizeKey();
            backend.ReadBack();
            foreach (SignStage stage in Enum.GetValues<SignStage>())
            {
                SignResult result = backend.SignInFreshProcess(stage);
                results.Add(result);
                uint expected = stage == SignStage.Cancel ? UserCancelled :
                    stage == SignStage.Approve ? 0 : SilentContext;
                bool signing = stage == SignStage.Approve;
                if (result.Stage != StageName(stage) || result.Api != "sign" || !result.KeyMatched ||
                    result.Status != expected || result.Verified != signing ||
                    result.SignatureLength != (signing ? 64 : 0))
                    throw new ProbeFailure(StageName(stage) + "_unexpected_result", result.Status);
            }
            passed = true;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            reason = error is ProbeFailure failure ? failure.Reason : "runtime_failure";
            if (error is ProbeFailure { Status: uint code }) status = $"0x{code:X8}";
            propertyFailure = (error as ProbeFailure)?.PropertyFailure;
        }
        finally
        {
            bool deleteFailed = false;
            if (backend.OwnsKey)
            {
                try { backend.DeleteOwnedKey(); }
                catch (Exception error) when (error is not OutOfMemoryException)
                {
                    deleteFailed = true;
                    passed = false;
                    cleanupReason = error is ProbeFailure failure ? failure.Reason : "cleanup_delete_failed";
                    if (error is ProbeFailure { Status: uint code }) cleanupStatus = $"0x{code:X8}";
                }
            }
            if (backend.CreationAttempted)
            {
                try
                {
                    absenceObservation = backend.IsAbsent() ? "absent" : "present";
                    cleanup = absenceObservation;
                }
                catch (Exception error) when (error is not OutOfMemoryException)
                {
                    absenceObservation = "unknown";
                    absenceReason = error is ProbeFailure failure ? failure.Reason : "cleanup_absence_readback_failed";
                    if (error is ProbeFailure { Status: uint code }) absenceStatus = $"0x{code:X8}";
                    cleanup = "unknown";
                    cleanupReason ??= "cleanup_absence_readback_failed";
                }
                // Keep the conservative legacy summary, but never erase the independent observation.
                // Even an observed absence does not turn a failed deletion into a successful trial.
                if (deleteFailed) cleanup = "unknown";
                if (cleanup != "absent")
                {
                    passed = false;
                    cleanupReason ??= "cleanup_key_present";
                    if (reason == "sequence_pass") reason = "cleanup_not_proven";
                }
            }
        }
        return new("WVAC_SIGNER_CAPABILITY_PROBE_V1", passed ? "PASS" :
            backend.CreationAttempted ? "FAIL" : "NOT_EXECUTED", reason, status,
            backend.CreationAttempted, cleanup, cleanupReason, cleanupStatus, true, results,
            PropertyFailure: propertyFailure, AbsenceObservation: absenceObservation,
            AbsenceReason: absenceReason, AbsenceStatus: absenceStatus);
    }
}
