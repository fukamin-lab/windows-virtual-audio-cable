using System.Security.Cryptography;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal interface IFirstSoundProcessSession
{
    ValueTask<ProcessExecutionResult> RunAsync(
        FixedProcessRequest request,
        CancellationToken cancellationToken);
}

// A terminal observation of the same fixed invocation, independent of audio/result validity.
// The runner derives this from its held job/process handles and bounded stream/channel drains.
internal sealed record FirstSoundProcessStopEvidence(string Status, long StdoutBytes,
    string StdoutSha256, long StderrBytes, string StderrSha256);

// Same-invocation stop observation only: neither public wire validity nor audio success.
internal static class FirstSoundProcessStopObservation
{
    internal static bool IsStopped(ProcessExecutionResult result) =>
        result.ProcessMayHaveRun && !result.ProcessMayBeAlive && !result.ExitDrainUncertain &&
        result.Status is ProcessExecutionStatus.Completed or ProcessExecutionStatus.TimedOut or
            ProcessExecutionStatus.Cancelled or ProcessExecutionStatus.OutputLimitExceeded or
            ProcessExecutionStatus.SecretChannelUnavailable;
}

internal sealed record FirstSoundProcessEvidence(
    bool Passed,
    string Reason,
    string? FailedStep,
    JsonElement PublicResult,
    int ProcessExitCode);

// This port owns only one fixed LiveAudio child invocation and its public result validation.
// Approval, Run ID, RecoveryCard transitions, and production activation remain outside it.
internal sealed class FirstSoundProcessPort : IDisposable
{
    private const int SampleRate = 48_000;
    private const int ShortSeconds = 10;
    private const int FiveMinuteSeconds = 300;
    private const double MaximumClockDeltaSeconds = 1;

    private static readonly string[] ExpectedSteps =
    [
        "role_bind",
        "open_shared_cable_a",
        "open_shared_cable_b",
        "short_cable_a",
        "short_cable_b",
        "short_simultaneous",
        "five_minute_simultaneous",
        "stop_residual",
    ];

    private readonly IFirstSoundProcessSession _session;
    private readonly EndpointSelectorAsset _selector;
    private byte[]? _digestKey;
    private int _attempted;

    // The connection need not gain access to ProtectedReceipts internals to reuse this port.
    internal FirstSoundProcessPort(IFirstSoundProcessSession session, string runId,
        string deviceInstanceId, string publishedInf, ReadOnlySpan<byte> digestKey)
        : this(session, new EndpointSelectorAsset(runId, deviceInstanceId, publishedInf), digestKey)
    {
    }

    internal FirstSoundProcessPort(
        IFirstSoundProcessSession session,
        EndpointSelectorAsset selector,
        ReadOnlySpan<byte> digestKey)
    {
        _session = session ?? throw new ArgumentNullException(nameof(session));
        _selector = selector ?? throw new ArgumentNullException(nameof(selector));
        if (digestKey.Length != 32)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        _digestKey = digestKey.ToArray();
    }

    internal async ValueTask<FirstSoundProcessEvidence> RunOnceAsync(
        CancellationToken cancellationToken,
        Action<FirstSoundProcessStopEvidence>? onStopped = null)
    {
        if (Interlocked.Exchange(ref _attempted, 1) != 0)
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }

        byte[] key = Interlocked.Exchange(ref _digestKey, null) ??
            throw new OperatorException(OperatorReason.StateUnavailable);
        FixedProcessRequest? request = null;
        try
        {
            request = FixedProcessCatalog.CreateFirstSound(_selector, key);
            using ProcessExecutionResult result = await _session.RunAsync(
                request, cancellationToken).ConfigureAwait(false);
            // Persist stop proof before parsing the public result. A missing/uncertain observation
            // is never upgraded by a PID/name search, session disposal or a later fresh session.
            if (FirstSoundProcessStopObservation.IsStopped(result))
            {
                onStopped?.Invoke(new(result.Status.ToString(), result.StdoutBytes,
                    result.StdoutSha256, result.StderrBytes, result.StderrSha256));
            }
            RequireCompleted(result);
            JsonElement publicResult = ParseSingleJsonLine(result.Stdout);
            return Validate(publicResult, result.ExitCode!.Value);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (request is not null)
            {
                CryptographicOperations.ZeroMemory(request.Stdin);
                CryptographicOperations.ZeroMemory(request.Secret);
            }
        }
    }

    public void Dispose()
    {
        byte[]? key = Interlocked.Exchange(ref _digestKey, null);
        if (key is not null)
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static void RequireCompleted(ProcessExecutionResult result)
    {
        if (result.Status != ProcessExecutionStatus.Completed ||
            result.ExitCode is null or < 0 or > 255 ||
            !result.ProcessMayHaveRun || result.ProcessMayBeAlive ||
            result.ExitDrainUncertain || result.StderrBytes != 0)
        {
            throw EvidenceFailure();
        }
    }

    private static JsonElement ParseSingleJsonLine(byte[] stdout)
    {
        int first = Array.IndexOf(stdout, (byte)'\n');
        int length = first >= 0 ? first + 1 : stdout.Length;
        if (length == 0 || stdout.AsSpan(length).ContainsAnyExcept((byte)'\r', (byte)'\n'))
        {
            throw EvidenceFailure();
        }

        byte[] copy = stdout.AsSpan(0, length).ToArray();
        try
        {
            using JsonDocument document = StrictJson.Parse(copy);
            return document.RootElement.Clone();
        }
        catch (OperatorException)
        {
            throw EvidenceFailure();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    internal static FirstSoundProcessEvidence Validate(JsonElement root, int exitCode)
    {
        try
        {
            Dictionary<string, JsonElement> wire = StrictJson.RequireObject(
                root, "status", "defaults_unchanged", "details");
            string status = StrictJson.RequireOneOf(
                wire["status"], "first_sound_pass", "first_sound_failure");
            bool defaultsUnchanged = StrictJson.RequireBoolean(wire["defaults_unchanged"]);
            Dictionary<string, JsonElement> details = StrictJson.RequireObject(
                wire["details"], "schema", "fixed_sequence",
                "public_wire_excludes_raw_identity", "steps", "verdict", "reason");

            StrictJson.RequireLiteral(details["schema"], "WVAC_FIRST_SOUND_V1");
            if (!StrictJson.RequireBoolean(details["fixed_sequence"]) ||
                !StrictJson.RequireBoolean(details["public_wire_excludes_raw_identity"]))
            {
                throw EvidenceFailure();
            }

            string verdict = StrictJson.RequireOneOf(details["verdict"], "PASS", "FAIL");
            string reason = StrictJson.RequireString(details["reason"]);
            (bool stepsPassed, string? failedStep, string finalReason) =
                ValidateSteps(details["steps"]);

            bool passed = exitCode == 0 &&
                string.Equals(status, "first_sound_pass", StringComparison.Ordinal) &&
                defaultsUnchanged && string.Equals(verdict, "PASS", StringComparison.Ordinal) &&
                stepsPassed && failedStep is null &&
                string.Equals(reason, "first_sound_sequence_pass", StringComparison.Ordinal);
            bool failed = exitCode is 2 or 4 or 7 or 8 &&
                string.Equals(status, "first_sound_failure", StringComparison.Ordinal) &&
                string.Equals(verdict, "FAIL", StringComparison.Ordinal) &&
                !stepsPassed && failedStep is not null &&
                string.Equals(reason, finalReason, StringComparison.Ordinal) &&
                FailureMatchesExitCode(exitCode, defaultsUnchanged, failedStep, reason);

            if (!passed && !failed)
            {
                throw EvidenceFailure();
            }
            return new FirstSoundProcessEvidence(
                passed, reason, failedStep, root.Clone(), exitCode);
        }
        catch (OperatorException)
        {
            throw EvidenceFailure();
        }
    }

    private static bool FailureMatchesExitCode(
        int exitCode,
        bool defaultsUnchanged,
        string failedStep,
        string reason) => exitCode switch
        {
            2 => !defaultsUnchanged &&
                string.Equals(failedStep, "role_bind", StringComparison.Ordinal) &&
                string.Equals(reason, "selector_failure", StringComparison.Ordinal),
            4 => defaultsUnchanged &&
                string.Equals(failedStep, "role_bind", StringComparison.Ordinal) &&
                string.Equals(reason, "endpoint_attestation_failure", StringComparison.Ordinal),
            7 => !defaultsUnchanged &&
                (string.Equals(failedStep, "role_bind", StringComparison.Ordinal) ||
                 string.Equals(failedStep, "defaults_unchanged", StringComparison.Ordinal)) &&
                string.Equals(reason, "defaults_changed", StringComparison.Ordinal),
            8 when defaultsUnchanged =>
                !string.Equals(failedStep, "defaults_unchanged", StringComparison.Ordinal) &&
                !string.Equals(reason, "selector_failure", StringComparison.Ordinal) &&
                !(string.Equals(failedStep, "role_bind", StringComparison.Ordinal) &&
                  string.Equals(reason, "defaults_readback_failure", StringComparison.Ordinal)),
            8 =>
                (string.Equals(failedStep, "role_bind", StringComparison.Ordinal) ||
                 string.Equals(failedStep, "defaults_unchanged", StringComparison.Ordinal)) &&
                string.Equals(reason, "defaults_readback_failure", StringComparison.Ordinal),
            _ => false,
        };

    private static (bool Passed, string? FailedStep, string FinalReason) ValidateSteps(
        JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Array)
        {
            throw EvidenceFailure();
        }

        JsonElement[] steps = element.EnumerateArray().ToArray();
        if (steps.Length is < 1 or > 9)
        {
            throw EvidenceFailure();
        }

        bool regularFailureSeen = false;
        long? fiveMinuteFrames = null;
        string? failedStep = null;
        string finalReason = string.Empty;
        for (int index = 0; index < steps.Length; index++)
        {
            Dictionary<string, JsonElement> step = StrictJson.RequireObject(
                steps[index], "step", "system_monotonic_elapsed_seconds",
                "unbiased_elapsed_seconds", "frames", "verdict", "reason");
            string name = StrictJson.RequireString(step["step"]);
            bool restorationReadback = string.Equals(
                name, "defaults_unchanged", StringComparison.Ordinal);
            if (restorationReadback)
            {
                if (index == 0 || index != steps.Length - 1 ||
                    index > ExpectedSteps.Length ||
                    (!regularFailureSeen && index != ExpectedSteps.Length))
                {
                    throw EvidenceFailure();
                }
            }
            else if (index >= ExpectedSteps.Length ||
                !string.Equals(name, ExpectedSteps[index], StringComparison.Ordinal) ||
                regularFailureSeen)
            {
                throw EvidenceFailure();
            }

            double systemSeconds = RequireNonNegativeFinite(
                step["system_monotonic_elapsed_seconds"]);
            double unbiasedSeconds = RequireNonNegativeFinite(step["unbiased_elapsed_seconds"]);
            if (step["frames"].ValueKind != JsonValueKind.Number ||
                !step["frames"].TryGetInt64(out long frames) || frames < 0)
            {
                throw EvidenceFailure();
            }
            string stepVerdict = StrictJson.RequireOneOf(step["verdict"], "PASS", "FAIL");
            string stepReason = StrictJson.RequireString(step["reason"]);
            RequireProducerStepReason(name, stepVerdict, stepReason);
            if (string.Equals(stepVerdict, "PASS", StringComparison.Ordinal))
            {
                RequireSuccessfulStepMetrics(
                    name, systemSeconds, unbiasedSeconds, frames, fiveMinuteFrames);
                if (name == "five_minute_simultaneous") fiveMinuteFrames = frames;
            }
            finalReason = stepReason;
            if (restorationReadback &&
                !string.Equals(stepVerdict, "FAIL", StringComparison.Ordinal))
            {
                throw EvidenceFailure();
            }
            if (string.Equals(stepVerdict, "FAIL", StringComparison.Ordinal))
            {
                if (!restorationReadback && regularFailureSeen)
                {
                    throw EvidenceFailure();
                }
                regularFailureSeen = true;
                failedStep = name;
            }
        }

        bool completePass = steps.Length == ExpectedSteps.Length && !regularFailureSeen;
        if (!completePass && failedStep is null)
        {
            throw EvidenceFailure();
        }
        return (completePass, failedStep, finalReason);
    }

    private static void RequireSuccessfulStepMetrics(
        string step, double systemSeconds, double unbiasedSeconds, long frames,
        long? fiveMinuteFrames)
    {
        if (step is "role_bind" or "open_shared_cable_a" or "open_shared_cable_b")
        {
            if (frames != 0) throw EvidenceFailure();
            return;
        }
        if (step == "stop_residual")
        {
            // The producer copies the preceding audio count but times this fresh check separately.
            if (fiveMinuteFrames is null || frames != fiveMinuteFrames.Value)
                throw EvidenceFailure();
            return;
        }

        int seconds = step switch
        {
            "short_cable_a" or "short_cable_b" or "short_simultaneous" => ShortSeconds,
            "five_minute_simultaneous" => FiveMinuteSeconds,
            _ => throw EvidenceFailure(),
        };
        // Simultaneous reports the minimum count of the active cables, never their sum.
        if (frames != (long)seconds * SampleRate ||
            systemSeconds < seconds || unbiasedSeconds < seconds ||
            Math.Abs(systemSeconds - unbiasedSeconds) > MaximumClockDeltaSeconds)
        {
            throw EvidenceFailure();
        }
    }

    private static void RequireProducerStepReason(
        string step,
        string verdict,
        string reason)
    {
        bool allowed = string.Equals(verdict, "PASS", StringComparison.Ordinal)
            ? step switch
            {
                "role_bind" => reason == "roles_bound",
                "open_shared_cable_a" or "open_shared_cable_b" =>
                    reason == "shared_open_only_pass",
                "short_cable_a" or "short_cable_b" or "short_simultaneous" or
                    "five_minute_simultaneous" => reason == "audio_case_pass",
                "stop_residual" => reason == "stop_residual_clean",
                _ => false,
            }
            : step switch
            {
                "role_bind" => IsRoleFailure(reason) ||
                    reason is "role_binding_runtime_failure" or "selector_failure" or
                        "defaults_readback_failure",
                "open_shared_cable_a" or "open_shared_cable_b" =>
                    IsRoleFailure(reason) || reason is "shared_open_failure" or "cancelled",
                "short_cable_a" or "short_cable_b" or "short_simultaneous" or
                    "five_minute_simultaneous" =>
                    IsRoleFailure(reason) || reason is "playback_timeout" or
                        "defaults_readback_failure" or "audio_runtime_failure" or
                        "duration_requirement_failure" or "integrity_failure" or
                        "isolation_failure" or "cancelled",
                "stop_residual" => IsRoleFailure(reason) ||
                    reason is "five_minute_result_missing" or "stop_residual_failure" or
                        "stop_residual_runtime_failure",
                "defaults_unchanged" =>
                    reason is "defaults_changed" or "defaults_readback_failure",
                _ => false,
            };
        if (!allowed)
        {
            throw EvidenceFailure();
        }
    }

    private static bool IsRoleFailure(string reason) => reason is
        "package_ownership_failure" or "role_missing" or "role_duplicate" or
        "role_ambiguous" or "role_wrong_flow" or "role_wrong_state" or
        "role_cross_reuse" or "friendly_name_only" or "role_identity_changed" or
        "defaults_changed" or "endpoint_attestation_failure";

    private static double RequireNonNegativeFinite(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetDouble(out double number) ||
            !double.IsFinite(number) || number < 0)
        {
            throw EvidenceFailure();
        }
        return number;
    }

    private static OperatorException EvidenceFailure() =>
        new(OperatorReason.EvidenceGateFailed);
}
